"use client";

import { useEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, Check, Download, FileText, Globe, ShieldCheck, X } from "lucide-react";
import {
  ExpandableSearch,
  GlossCard,
  HoldConfirmButton,
  MagneticWrap,
  MorphActionButton,
  OriginExportMenu,
  SkeletonBlock,
  SlidingNav,
} from "../components/ui/tactile-motion";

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
  novaPayChecks?: Array<{
    id: string;
    endpoint: string;
    exploitedBefore: boolean;
    blockedAfter: boolean;
    regressionOk: boolean;
  }>;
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
  polyglotChecks?: Array<{
    cwe: string;
    label: string;
    file: string;
    detected: boolean;
    patchVerified: boolean;
    controlFile?: boolean;
  }>;
  compliance: Array<{ standard: string; control: string; readinessPct: number; note: string }>;
}

const PLAIN: Record<string, { title: string; short: string; desc: string; defaultInput: string; readOnlyHint?: string }> = {
  "ZT-001": { title: "Cross-account invoice access", short: "Invoices", desc: "One customer can open another customer's private invoice.", defaultInput: "inv-1001" },
  "ZT-002": { title: "Search filter bypass", short: "Search", desc: "A crafted search query returns other customers' payments.", defaultInput: "' OR 1=1 --" },
  "ZT-003": { title: "Duplicate refund balance drain", short: "Refunds", desc: "Simultaneous refund requests withdraw more than the balance.", defaultInput: "", readOnlyHint: "Sends 8 simultaneous $50 refund requests against a $100 balance." },
  "ZT-004": { title: "Unauthorized admin upgrade", short: "Account", desc: "Editing a user profile grants administrator access to the vault.", defaultInput: '{"role":"admin","name":"Bob"}' },
  "ZT-005": { title: "Unescaped receipt content", short: "Receipts", desc: "A receipt note renders raw markup instead of plain text.", defaultInput: "<script>alert('xss')</script>" },
  "ZT-006": { title: "Restricted file download", short: "Downloads", desc: "A modified filename reads private files outside the export folder.", defaultInput: "../../etc/secrets.env" },
};

const SOURCE_LABELS: Record<ScanRecord["sourceType"], string> = {
  twin: "Sandbox",
  repo: "Repository",
  openapi: "API spec",
  dynamic: "Live URL",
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

const SCAN_CAPABILITIES = [
  { title: "Source code patterns", desc: "Flags unsafe queries, dynamic shell execution, unescaped HTML, weak hashing, and exposed credentials." },
  { title: "Dependency advisories", desc: "Checks npm and Python manifests against live vulnerability records and suggests compatible patched releases." },
  { title: "API auth contracts", desc: "Detects missing security schemes, unauthenticated mutating routes, and object-ID endpoints needing ownership checks." },
  { title: "Live runtime probes", desc: "Evaluates CORS reflection, missing headers, exposed paths, weak tokens, and burst rate-limiting behavior." },
];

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

function formatTime(iso: string): string {
  return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function formatDateShort(iso: string): string {
  return new Date(iso).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function StatusPill({ status }: { status: Finding["status"] }) {
  const cfg =
    status === "blocked_verified"
      ? { label: "Fixed", fg: "var(--status-ok)", bg: "var(--status-ok-soft)" }
      : status === "proven"
        ? { label: "Exposed", fg: "var(--status-alert)", bg: "var(--status-alert-soft)" }
        : { label: "Untested", fg: "var(--text-muted)", bg: "var(--bg-subtle)" };
  return (
    <span
      key={status}
      className={`inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-1 text-[12px] font-medium transition-colors duration-200 ${status === "blocked_verified" ? "status-splash pill-squash-pop" : ""}`}
      style={{ color: cfg.fg, background: cfg.bg }}
    >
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

function BoolMark({ ok, positiveLabel = "Pass", negativeLabel = "Fail" }: { ok: boolean; positiveLabel?: string; negativeLabel?: string }) {
  return (
    <span className="inline-flex items-center gap-1 text-[12px] font-medium" style={{ color: ok ? "var(--status-ok)" : "var(--status-alert)" }}>
      {ok ? <Check className="h-3.5 w-3.5" /> : <X className="h-3.5 w-3.5" />}
      {ok ? positiveLabel : negativeLabel}
    </span>
  );
}

function FlowMap({
  nodes,
  edges,
  selectedNodeId,
  flowFilter,
  onSelectNode,
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedNodeId: string | null;
  flowFilter: "all" | "compromised" | "hardened";
  onSelectNode: (node: GraphNode) => void;
}) {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const boxW = 144;
  const hw = boxW / 2;
  const matchesFilter = (n: GraphNode) => flowFilter === "all" || n.kind === "entry" || n.status === flowFilter;

  return (
    <svg viewBox="0 0 640 390" className="h-auto w-full aspect-[640/390]" aria-label="Application request flow">
      {edges.map((e, i) => {
        const a = byId.get(e.from);
        const b = byId.get(e.to);
        if (!a || !b) return null;
        const x1 = a.x + (a.kind === "entry" ? 50 : hw);
        const x2 = b.x - hw;
        const dimmed = flowFilter !== "all" && b.status !== flowFilter;
        const stroke = e.active ? "var(--status-alert)" : b.status === "hardened" ? "var(--status-ok)" : "rgba(255,255,255,0.14)";
        return (
          <path
            key={i}
            d={`M ${x1} ${a.y} C ${(x1 + x2) / 2} ${a.y}, ${(x1 + x2) / 2} ${b.y}, ${x2} ${b.y}`}
            fill="none"
            stroke={stroke}
            strokeWidth={e.active ? 2 : 1.2}
            opacity={dimmed ? 0.14 : e.active ? 0.88 : b.status === "hardened" ? 0.65 : 0.9}
          />
        );
      })}
      {nodes.map((n) => {
        const isSel = selectedNodeId === n.id;
        const dimmed = !matchesFilter(n);
        const w = n.kind === "entry" ? 100 : boxW;
        const half = w / 2;
        const dot = n.status === "compromised" ? "var(--status-alert)" : n.status === "hardened" ? "var(--status-ok)" : "rgba(255,255,255,0.28)";
        const stroke = isSel ? "rgba(255,255,255,0.52)" : n.status === "compromised" ? "rgba(248,113,113,0.48)" : n.status === "hardened" ? "rgba(52,211,153,0.38)" : "rgba(255,255,255,0.11)";
        return (
          <g
            key={n.id}
            style={{ cursor: "pointer", transition: "opacity 140ms ease" }}
            opacity={dimmed ? 0.25 : 1}
            onClick={() => onSelectNode(n)}
          >
            <rect x={n.x - half} y={n.y - 18} width={w} height={36} rx={10} fill={isSel ? "#1f1f26" : "#121216"} stroke={stroke} strokeWidth={isSel ? 1.5 : 1} />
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
  const [storageMode, setStorageMode] = useState<string | null>(null);
  const [tab, setTab] = useState<"overview" | "scan" | "benchmarks" | "flow" | "history">("overview");
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);
  const [benchRunning, setBenchRunning] = useState(false);
  const [activeHop, setActiveHop] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string>("ZT-004");
  const [selectedNodeId, setSelectedNodeId] = useState<string>("route-profile");
  const [flowFilter, setFlowFilter] = useState<"all" | "compromised" | "hardened">("all");
  const [input, setInput] = useState<string>(PLAIN["ZT-004"].defaultInput);
  const [result, setResult] = useState<{ exposed: boolean; label: string; detail: string } | null>(null);
  const [filter, setFilter] = useState<"all" | "issues" | "fixes" | "system">("all");
  const [historyQuery, setHistoryQuery] = useState("");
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
    fetch(`${API_BASE}/healthz`)
      .then((r) => r.json())
      .then((d: { storage?: string }) => setStorageMode(d.storage ?? null))
      .catch(() => {});
    fetch(`${API_BASE}/api/state`).then((r) => r.json()).then((d: Snapshot) => setSnap(d)).catch(() => {});
    fetch(`${API_BASE}/api/scans`)
      .then((r) => r.json())
      .then((d: { items?: ScanRecord[]; storage?: string }) => {
        if (d.storage) setStorageMode(d.storage);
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
    const matchNode = snap?.graph.nodes.find((n) => n.vulnId === id);
    if (matchNode) setSelectedNodeId(matchNode.id);
    if (scrollMobile && typeof window !== "undefined" && window.innerWidth < 1024) {
      setTimeout(() => inspectorRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 40);
    }
  };

  const stepCheck = (dir: -1 | 1) => {
    if (!findings.length) return;
    const idx = findings.findIndex((f) => f.id === selectedId);
    const nextIdx = (idx + dir + findings.length) % findings.length;
    selectCheck(findings[nextIdx].id, false);
  };

  const runChecks = async () => {
    setResult(null);
    await fetch(`${API_BASE}/api/checks/run`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  };

  const fixIssues = async () => {
    setResult(null);
    await fetch(`${API_BASE}/api/checks/fix`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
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
  const totalChecks = snap?.stats.total ?? 6;
  const provenCount = snap?.stats.proven ?? 0;
  const hardenedCount = snap?.stats.hardened ?? 0;
  const untestedCount = Math.max(0, totalChecks - provenCount - hardenedCount);
  const pct = totalChecks > 0 ? Math.round((hardenedCount / totalChecks) * 100) : 0;
  const hasProven = provenCount > 0;
  const allFixed = totalChecks > 0 && hardenedCount === totalChecks;
  const isUntested = provenCount === 0 && hardenedCount === 0;
  const primaryActionLabel = hasProven ? "Fix this" : "Run security checks";
  const primaryAction = () => void (hasProven ? fixIssues() : runChecks());

  const ledger = snap?.ledger ?? [];
  const issueEvents = ledger.filter((e) => e.team === "red").length;
  const fixEvents = ledger.filter((e) => e.team === "blue").length;
  const systemEvents = ledger.filter((e) => e.team === "system").length;
  const filtered = ledger.filter((e) => {
    const teamOk =
      filter === "issues" ? e.team === "red" : filter === "fixes" ? e.team === "blue" : filter === "system" ? e.team === "system" : true;
    const q = historyQuery.trim().toLowerCase();
    return teamOk && (!q || cleanText(e.summary).toLowerCase().includes(q) || e.eventHash.toLowerCase().includes(q));
  });

  const selectedScanFinding = activeScan?.findings.find((f) => f.findingKey === selectedFindingKey) ?? activeScan?.findings[0];
  const graphNodes = snap?.graph.nodes ?? [];
  const graphEdges = snap?.graph.edges ?? [];
  const selectedNode = graphNodes.find((n) => n.id === selectedNodeId) ?? graphNodes[0];

  const storageLabel = storageMode === "postgres" ? "Persistent database connected" : storageMode === "memory_fallback" ? "Session storage active" : "Connecting…";

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-10 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)]/90 backdrop-blur">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-5 py-3.5 md:px-8">
          <div className="flex items-center gap-3">
            <span className="text-[15px] font-semibold tracking-[-0.02em]">ZeroTrust Twin</span>
            <span
              className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11.5px] font-medium transition-colors duration-200"
              style={{
                background: snap?.duelRunning
                  ? "var(--status-warn-soft)"
                  : hasProven
                    ? "var(--status-alert-soft)"
                    : allFixed
                      ? "var(--status-ok-soft)"
                      : "var(--bg-subtle)",
                color: snap?.duelRunning
                  ? "var(--status-warn)"
                  : hasProven
                    ? "var(--status-alert)"
                    : allFixed
                      ? "var(--status-ok)"
                      : "var(--text-muted)",
              }}
            >
              <span
                className="h-1.5 w-1.5 rounded-full"
                style={{
                  background: snap?.duelRunning
                    ? "var(--status-warn)"
                    : hasProven
                      ? "var(--status-alert)"
                      : allFixed
                        ? "var(--status-ok)"
                        : "var(--text-muted)",
                }}
              />
              {snap?.duelRunning ? (hasProven ? "Fixing" : "Scanning") : hasProven ? "Needs attention" : allFixed ? "Protected" : "Ready to scan"}
            </span>
          </div>

          <SlidingNav
            items={[["overview", "Overview"], ["scan", "Scan target"], ["benchmarks", "Benchmarks"], ["flow", "Flow map"], ["history", "History"]] as const}
            active={tab}
            onChange={setTab}
          />

          <div className="order-2 flex items-center gap-2 sm:order-3">
            <HoldConfirmButton disabled={snap?.duelRunning} onConfirm={() => void resetAll()} />
            <MagneticWrap disabled={snap?.duelRunning}>
              <MorphActionButton
                loading={Boolean(snap?.duelRunning)}
                disabled={!snap}
                idleLabel={primaryActionLabel}
                loadingLabel={hasProven ? "Applying fixes" : "Running security checks"}
                onClick={primaryAction}
              />
            </MagneticWrap>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1440px] px-5 py-6 md:px-8">
        {/* Hero summary bar (with subtle pointer-tracked tilt & sheen) */}
        <GlossCard className="mb-6 grid grid-cols-1 gap-6 p-6 md:grid-cols-12 md:items-center" maxTilt={1.3}>
          <div className="md:col-span-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[12.5px] font-medium text-[var(--text-muted)]">Overall risk score</span>
              <span className="inline-flex items-center gap-1.5 text-[12px] text-[var(--text-muted)]">
                <span className="h-1.5 w-1.5 rounded-full" style={{ background: storageMode === "postgres" ? "var(--status-ok)" : "var(--text-muted)" }} />
                {storageLabel}
              </span>
            </div>
            <div className="mt-1.5 flex flex-wrap items-baseline gap-3">
              <span
                className="tabular text-[40px] font-semibold leading-none tracking-[-0.03em] transition-colors duration-200"
                style={{
                  color: allFixed
                    ? "var(--status-ok)"
                    : hasProven && (snap?.maxCvss ?? 0) >= 8
                      ? "var(--status-alert)"
                      : hasProven && (snap?.maxCvss ?? 0) > 0
                        ? "var(--status-warn)"
                        : "var(--text-primary)",
                }}
              >
                {snap ? snap.maxCvss.toFixed(1) : "0.0"}
              </span>
              <span className="text-[14px] text-[var(--text-muted)]">
                {isUntested
                  ? "No checks run yet"
                  : hasProven
                    ? `${provenCount} open issue${provenCount === 1 ? "" : "s"} detected`
                    : `${hardenedCount} of ${totalChecks} checks verified`}
              </span>
            </div>
            <div className="mt-4 h-2 w-full overflow-hidden rounded-full bg-[var(--border-hairline)]">
              <div
                className="h-full rounded-full transition-all duration-500"
                style={{ width: `${pct}%`, background: allFixed ? "var(--status-ok)" : "var(--text-primary)" }}
              />
            </div>
          </div>

          <div className="grid grid-cols-3 gap-5 border-t border-[var(--border-hairline)] pt-5 md:col-span-6 md:border-t-0 md:border-l md:pt-0 md:pl-8">
            <div>
              <div className="text-[12.5px] text-[var(--text-muted)]">Open issues</div>
              <div className="tabular mt-1 text-[28px] font-semibold leading-none tracking-[-0.02em]" style={{ color: provenCount > 0 ? "var(--status-alert)" : "var(--text-primary)" }}>
                {provenCount}
              </div>
              <div className="mt-1.5 text-[11.5px] text-[var(--text-muted)]">{untestedCount} awaiting run</div>
            </div>
            <div>
              <div className="text-[12.5px] text-[var(--text-muted)]">Verified fixes</div>
              <div className="tabular mt-1 text-[28px] font-semibold leading-none tracking-[-0.02em]" style={{ color: hardenedCount > 0 ? "var(--status-ok)" : "var(--text-primary)" }}>
                {hardenedCount}
              </div>
              <div className="mt-1.5 text-[11.5px] text-[var(--text-muted)]">{pct}% complete</div>
            </div>
            <div>
              <div className="text-[12.5px] text-[var(--text-muted)]">Saved scans</div>
              <div className="tabular mt-1 text-[28px] font-semibold leading-none tracking-[-0.02em]">{scans.length}</div>
              <div className="mt-1.5 text-[11.5px] text-[var(--text-muted)]">
                <button onClick={() => setTab("scan")} className="transition-colors hover:text-[var(--text-primary)]">
                  Scan target →
                </button>
              </div>
            </div>
          </div>
        </GlossCard>

        {/* OVERVIEW */}
        {tab === "overview" && (
          <div key="overview" className="panel-enter space-y-6">
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <section className="flex flex-col lg:col-span-5">
                <div className="mb-3 flex items-center justify-between px-1">
                  <h2 className="text-[13px] font-semibold text-[var(--text-secondary)]">Security checks ({findings.length})</h2>
                  <button
                    onClick={() => setTab("flow")}
                    className="inline-flex items-center gap-1 text-[12px] font-medium text-[var(--text-muted)] transition-colors hover:text-[var(--text-primary)]"
                  >
                    View flow map <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
                <div className="flex-1 space-y-2.5">
                  {!snap &&
                    Array.from({ length: 6 }).map((_, i) => (
                      <div key={i} className="card p-4">
                        <SkeletonBlock className="h-4 w-48" />
                        <SkeletonBlock className="mt-2 h-3 w-full" />
                      </div>
                    ))}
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
                </div>
              </section>

              <section ref={inspectorRef} className="flex scroll-mt-24 flex-col lg:col-span-7">
                <div className="mb-3 flex items-center justify-between px-1">
                  <h2 className="text-[13px] font-semibold text-[var(--text-secondary)]">Live inspector</h2>
                  <div className="flex items-center gap-1.5">
                    <button onClick={() => stepCheck(-1)} aria-label="Previous check" className="btn-outline h-7 w-7 p-0">
                      <ArrowLeft className="h-3.5 w-3.5" />
                    </button>
                    <button onClick={() => stepCheck(1)} aria-label="Next check" className="btn-outline h-7 w-7 p-0">
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
                {!snap && (
                  <div className="card flex-1 space-y-5 p-6">
                    <div>
                      <SkeletonBlock className="h-6 w-64" />
                      <SkeletonBlock className="mt-2 h-4 w-80 max-w-full" />
                    </div>
                    <SkeletonBlock className="h-10 w-full" />
                    <SkeletonBlock className="h-36 w-full" />
                  </div>
                )}
                {selected && (
                  <div className="card flex flex-1 flex-col divide-y divide-[var(--border-hairline)] overflow-hidden">
                    <div className="p-6">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <h3 className="text-[20px] font-semibold tracking-[-0.02em]">{copy?.title ?? selected.id}</h3>
                          <p className="mt-1 text-[14px] text-[var(--text-muted)]">{copy?.desc}</p>
                          <p className="code mt-2 text-[11.5px] text-[var(--text-muted)]">{selected.endpoint}</p>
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

                    <div className="flex-1 p-6">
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

            {/* Bottom 3-column summary row */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <section className="card p-6 lg:col-span-4">
                <h3 className="text-[14px] font-semibold">Verification breakdown</h3>
                <p className="mt-0.5 text-[12.5px] text-[var(--text-muted)]">Live distribution across all {totalChecks} checks</p>
                <div className="mt-5 space-y-4">
                  {[
                    { label: "Verified fixes", count: hardenedCount, color: "var(--status-ok)" },
                    { label: "Open issues", count: provenCount, color: "var(--status-alert)" },
                    { label: "Awaiting run", count: untestedCount, color: "var(--text-muted)" },
                  ].map((row) => {
                    const ratio = totalChecks > 0 ? Math.round((row.count / totalChecks) * 100) : 0;
                    return (
                      <div key={row.label}>
                        <div className="mb-1.5 flex items-center justify-between text-[12.5px]">
                          <span className="text-[var(--text-secondary)]">{row.label}</span>
                          <span className="tabular text-[var(--text-muted)]">{row.count} · {ratio}%</span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--border-hairline)]">
                          <div className="h-full rounded-full transition-all duration-500" style={{ width: `${ratio}%`, background: row.color }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>

              <section className="card p-6 lg:col-span-4">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-[14px] font-semibold">Affected services</h3>
                  <button onClick={() => setTab("flow")} className="text-[12px] font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)]">
                    Full map →
                  </button>
                </div>
                <p className="mt-0.5 text-[12.5px] text-[var(--text-muted)]">Select any route to inspect its fix</p>
                <div className="mt-4 grid grid-cols-2 gap-2">
                  {findings.map((f) => {
                    const dot = f.status === "blocked_verified" ? "var(--status-ok)" : f.status === "proven" ? "var(--status-alert)" : "rgba(255,255,255,0.28)";
                    return (
                      <button
                        key={f.id}
                        onClick={() => selectCheck(f.id, true)}
                        className="flex items-center justify-between gap-2 rounded-lg bg-[var(--bg-canvas)] px-3 py-2.5 text-left text-[12.5px] font-medium transition-colors hover:bg-[var(--bg-subtle)]"
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: dot }} />
                          <span className="truncate">{PLAIN[f.id]?.short ?? f.id}</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </section>

              <section className="card flex flex-col p-6 lg:col-span-4">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-[14px] font-semibold">Recent activity</h3>
                  <button onClick={() => setTab("history")} className="text-[12px] font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)]">
                    Full log →
                  </button>
                </div>
                {ledger.length === 0 ? (
                  <div className="mt-4 flex flex-1 flex-col justify-between gap-4">
                    <p className="text-[13px] leading-relaxed text-[var(--text-muted)]">
                      No checks have been executed in this session yet. Run security checks to record verified proof for every route.
                    </p>
                    <div>
                      <button disabled={snap?.duelRunning} onClick={() => void runChecks()} className="btn-outline h-8 px-3 text-[12px]">
                        Run security checks
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="mt-3 divide-y divide-[var(--border-hairline)]">
                    {ledger.slice(-4).reverse().map((ev) => (
                      <div key={ev.seq} className="flex items-start justify-between gap-3 py-2.5 text-[12.5px]">
                        <div className="flex min-w-0 items-start gap-2.5">
                          <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: ev.team === "red" ? "var(--status-alert)" : ev.team === "blue" ? "var(--status-ok)" : "#9ca3af" }} />
                          <span className="line-clamp-2 text-[var(--text-secondary)]">{cleanText(ev.summary)}</span>
                        </div>
                        <span className="tabular shrink-0 text-[11px] text-[var(--text-muted)]">{formatTime(ev.ts)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>
          </div>
        )}

        {/* SCAN TARGET */}
        {tab === "scan" && (
          <div key="scan" className="panel-enter space-y-6">
            <section className="card p-6">
              <div className="mb-4 flex flex-wrap items-start justify-between gap-4 lg:flex-nowrap">
                <div className="min-w-0 max-w-2xl">
                  <h2 className="text-[16px] font-semibold">Scan a repository or API specification</h2>
                  <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">
                    Checks source files, dependency advisories, and endpoint authentication contracts. GitHub scans open a pull request automatically when write access is configured.
                  </p>
                </div>
                <div className="flex shrink-0 gap-1 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-1">
                  {([["repo", "Repository"], ["openapi", "API spec"], ["dynamic", "Live URL"]] as const).map(([m, lbl]) => (
                    <button
                      key={m}
                      onClick={() => setScanMode(m)}
                      className={`pill-squash rounded-lg px-3 py-1 text-[12px] font-medium ${scanMode === m ? "pill-squash-pop" : ""}`}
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
                  <MorphActionButton
                    loading={scanning}
                    disabled={!repoTarget.trim()}
                    idleLabel="Start scan"
                    loadingLabel="Scanning repository"
                    onClick={() => void runTargetScan()}
                    className="h-[38px] shrink-0"
                  />
                </div>
              ) : scanMode === "dynamic" ? (
                <div className="flex flex-col gap-2 sm:flex-row">
                  <input
                    value={dynamicUrl}
                    onChange={(e) => setDynamicUrl(e.target.value)}
                    placeholder="https://staging.example.com/healthz or authorized endpoint"
                    className="code h-[38px] min-h-[38px] flex-1 rounded-lg border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3 text-[12.5px] text-[var(--text-primary)] outline-none focus:border-white/40"
                  />
                  <MorphActionButton
                    loading={scanning}
                    disabled={!dynamicUrl.trim()}
                    idleLabel="Probe live URL"
                    loadingLabel="Probing live URL"
                    onClick={() => void runTargetScan()}
                    className="h-[38px] shrink-0"
                  />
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
                    <MorphActionButton
                      loading={scanning}
                      disabled={!openApiSpec.trim()}
                      idleLabel="Analyze API spec"
                      loadingLabel="Analyzing API spec"
                      onClick={() => void runTargetScan()}
                    />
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

            {/* Rich empty state workspace before first scan */}
            {!activeScan && (
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                <section className="card divide-y divide-[var(--border-hairline)] overflow-hidden lg:col-span-7">
                  <div className="p-6">
                    <h3 className="text-[15px] font-semibold">What gets checked</h3>
                    <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">Every scan generates exportable PDF, SARIF, and Markdown audit reports.</p>
                  </div>
                  <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] sm:grid-cols-2 sm:divide-x sm:divide-y-0">
                    {SCAN_CAPABILITIES.slice(0, 2).map((item) => (
                      <div key={item.title} className="p-6">
                        <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">{item.title}</div>
                        <p className="mt-1.5 text-[12.5px] leading-relaxed text-[var(--text-muted)]">{item.desc}</p>
                      </div>
                    ))}
                  </div>
                  <div className="grid grid-cols-1 divide-y divide-[var(--border-hairline)] sm:grid-cols-2 sm:divide-x sm:divide-y-0">
                    {SCAN_CAPABILITIES.slice(2).map((item) => (
                      <div key={item.title} className="p-6">
                        <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">{item.title}</div>
                        <p className="mt-1.5 text-[12.5px] leading-relaxed text-[var(--text-muted)]">{item.desc}</p>
                      </div>
                    ))}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 p-6">
                    <span className="mr-1 text-[12px] text-[var(--text-muted)]">Quick start:</span>
                    <button onClick={() => setScanMode("openapi")} className="btn-outline h-8 px-3 text-[12px]">
                      <FileText className="mr-1.5 h-3.5 w-3.5" /> Load sample API spec
                    </button>
                    <button onClick={() => setScanMode("dynamic")} className="btn-outline h-8 px-3 text-[12px]">
                      <Globe className="mr-1.5 h-3.5 w-3.5" /> Probe live endpoint
                    </button>
                  </div>
                </section>

                <section className="card flex flex-col p-6 lg:col-span-5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-[15px] font-semibold">Saved scans</h3>
                    <span className="tabular text-[12px] text-[var(--text-muted)]">{scans.length} stored</span>
                  </div>
                  <div className="mt-5 flex flex-1 flex-col items-start justify-center rounded-xl bg-[var(--bg-canvas)] p-6">
                    <ShieldCheck className="h-5 w-5 text-[var(--text-muted)]" />
                    <div className="mt-3 text-[14px] font-semibold">No saved scans yet</div>
                    <p className="mt-1 text-[12.5px] leading-relaxed text-[var(--text-muted)]">
                      Start a repository, API spec, or live URL scan above. Completed results persist automatically so you can compare runs and download reports anytime.
                    </p>
                  </div>
                </section>
              </div>
            )}

            {/* Skeleton handoff while scanning */}
            {scanning && (
              <div className="card grid grid-cols-1 gap-4 p-6 sm:grid-cols-3">
                <SkeletonBlock className="h-12 w-full" />
                <SkeletonBlock className="h-12 w-full" />
                <SkeletonBlock className="h-12 w-full" />
              </div>
            )}

            {/* Active scan summary strip */}
            {activeScan && (
              <section className="card grid grid-cols-2 gap-4 overflow-visible p-5 sm:grid-cols-3 lg:grid-cols-6 lg:items-center">
                <div className="col-span-2 min-w-0 sm:col-span-1">
                  <div className="text-[11.5px] text-[var(--text-muted)]">Target</div>
                  <div className="mt-0.5 truncate text-[14px] font-semibold" title={activeScan.targetName}>{activeScan.targetName}</div>
                </div>
                <div>
                  <div className="text-[11.5px] text-[var(--text-muted)]">Findings</div>
                  <div className="tabular mt-0.5 text-[18px] font-semibold">{activeScan.totalFindings}</div>
                </div>
                <div>
                  <div className="text-[11.5px] text-[var(--text-muted)]">Critical / High</div>
                  <div className="tabular mt-0.5 text-[18px] font-semibold" style={{ color: activeScan.criticalCount + activeScan.highCount > 0 ? "var(--status-alert)" : "var(--status-ok)" }}>
                    {activeScan.criticalCount + activeScan.highCount}
                  </div>
                </div>
                <div>
                  <div className="text-[11.5px] text-[var(--text-muted)]">Routes mapped</div>
                  <div className="tabular mt-0.5 text-[18px] font-semibold">{activeScan.routesDiscovered.length}</div>
                </div>
                <div>
                  <div className="text-[11.5px] text-[var(--text-muted)]">Dependencies</div>
                  <div className="tabular mt-0.5 text-[18px] font-semibold">{activeScan.dependenciesChecked}</div>
                </div>
                <div className="flex items-center lg:justify-end">
                  <OriginExportMenu scanId={activeScan.id} apiBase={API_BASE} />
                </div>
              </section>
            )}

            {activeScan && activeScan.killChains && activeScan.killChains.length > 0 && (
              <section className="card p-6">
                <h3 className="mb-4 text-[13px] font-semibold text-[var(--text-secondary)]">
                  Visual attack paths ({activeScan.killChains.length})
                </h3>
                <div className="space-y-4">
                  {activeScan.killChains.map((kc) => (
                    <div key={kc.id} className="rounded-xl bg-[var(--bg-canvas)] p-4">
                      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[14px] font-semibold text-[var(--text-primary)]">{kc.title}</span>
                        <SeverityPill severity={kc.severity} />
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded-lg bg-[var(--bg-surface)] px-3 py-1.5 text-[12px] font-medium text-[var(--text-muted)]">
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
                        <span className="rounded-lg bg-[var(--status-alert-soft)] px-3 py-1.5 text-[12px] font-medium text-[var(--status-alert)]">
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
                  <div className="flex items-center justify-between px-1">
                    <h3 className="text-[13px] font-semibold text-[var(--text-secondary)]">
                      Detected findings ({activeScan.findings.length})
                    </h3>
                    <span className="text-[12px] text-[var(--text-muted)]">{SOURCE_LABELS[activeScan.sourceType]}</span>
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

            {/* Persistent scan history table when ≥1 scan exists */}
            {scans.length > 0 && (
              <section className="card overflow-hidden">
                <div className="flex items-center justify-between border-b border-[var(--border-hairline)] px-6 py-4">
                  <h3 className="text-[14px] font-semibold">Saved scans ({scans.length})</h3>
                  <span className="text-[12px] text-[var(--text-muted)]">Select any row to view its findings</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-[13px]">
                    <thead className="border-b border-[var(--border-hairline)] text-[11.5px] font-medium text-[var(--text-muted)]">
                      <tr>
                        <th className="px-6 py-3 font-medium">Target</th>
                        <th className="px-4 py-3 font-medium">Type</th>
                        <th className="px-4 py-3 font-medium">Findings</th>
                        <th className="px-4 py-3 font-medium">Risk score</th>
                        <th className="px-6 py-3 text-right font-medium">Date</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-hairline)]">
                      {scans.map((s) => {
                        const isActive = activeScan?.id === s.id;
                        return (
                          <tr
                            key={s.id}
                            onClick={() => {
                              setActiveScan(s);
                              setSelectedFindingKey(s.findings[0]?.findingKey ?? null);
                              setPatchPreview(null);
                            }}
                            className="cursor-pointer transition-colors hover:bg-[var(--bg-elevated)]"
                            style={{ background: isActive ? "var(--bg-elevated)" : "transparent" }}
                          >
                            <td className="px-6 py-3 font-medium text-[var(--text-primary)]">{s.targetName}</td>
                            <td className="px-4 py-3 text-[var(--text-muted)]">{SOURCE_LABELS[s.sourceType]}</td>
                            <td className="tabular px-4 py-3 text-[var(--text-secondary)]">{s.totalFindings}</td>
                            <td className="tabular px-4 py-3" style={{ color: s.maxCvss >= 7 ? "var(--status-alert)" : s.maxCvss > 0 ? "var(--status-warn)" : "var(--status-ok)" }}>
                              {s.maxCvss.toFixed(1)}
                            </td>
                            <td className="tabular px-6 py-3 text-right text-[var(--text-muted)]">{formatDateShort(s.createdAt)}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>
        )}

        {/* BENCHMARKS */}
        {tab === "benchmarks" && (
          <div key="benchmarks" className="panel-enter space-y-6">
            <section className="card flex flex-wrap items-center justify-between gap-4 p-6">
              <div>
                <h2 className="text-[16px] font-semibold">Evaluation scorecard</h2>
                <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">
                  Live measured accuracy, speed, and patch verification across NovaPay and a multi-framework Express + FastAPI target.
                  {benchmark && <span className="tabular ml-2 text-[var(--text-muted)]">Last run {formatDateShort(benchmark.runAt)}</span>}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <a href={`${API_BASE}/api/report/executive.pdf`} className="btn-outline inline-flex items-center gap-1.5">
                  <Download className="h-3.5 w-3.5" /> Executive PDF
                </a>
                <MorphActionButton
                  loading={benchRunning}
                  idleLabel="Re-run benchmark"
                  loadingLabel="Running benchmark"
                  onClick={() => void runBenchmark()}
                />
              </div>
            </section>

            {!benchmark && (
              <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
                {Array.from({ length: 4 }).map((_, i) => (
                  <div key={i} className="card p-5">
                    <SkeletonBlock className="h-3 w-28" />
                    <SkeletonBlock className="mt-3 h-7 w-20" />
                    <SkeletonBlock className="mt-3 h-3 w-24" />
                  </div>
                ))}
              </div>
            )}

            {benchmark && (
              <>
                <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
                  <div className="card p-5">
                    <div className="text-[12px] text-[var(--text-muted)]">Issues proven &amp; blocked</div>
                    <div className="tabular mt-1.5 text-[28px] font-semibold leading-none text-[var(--status-ok)]">
                      {benchmark.novaPay.blockedOnReplay}/{benchmark.novaPay.totalChecks}
                    </div>
                    <div className="tabular mt-2 text-[11.5px] text-[var(--text-muted)]">Completed in {benchmark.novaPay.durationMs} ms</div>
                  </div>
                  <div className="card p-5">
                    <div className="text-[12px] text-[var(--text-muted)]">Normal usage passing</div>
                    <div className="tabular mt-1.5 text-[28px] font-semibold leading-none text-[var(--status-ok)]">
                      {benchmark.novaPay.regressionRatePct}%
                    </div>
                    <div className="mt-2 text-[11.5px] text-[var(--text-muted)]">{benchmark.novaPay.regressionsPassed} of {benchmark.novaPay.totalChecks} unaffected</div>
                  </div>
                  <div className="card p-5">
                    <div className="text-[12px] text-[var(--text-muted)]">Precision / Recall</div>
                    <div className="tabular mt-1.5 text-[28px] font-semibold leading-none">
                      {benchmark.polyglot.precisionPct}% / {benchmark.polyglot.recallPct}%
                    </div>
                    <div className="tabular mt-2 text-[11.5px] text-[var(--text-muted)]">{benchmark.polyglot.fp} false positives</div>
                  </div>
                  <div className="card p-5">
                    <div className="text-[12px] text-[var(--text-muted)]">Patches verified clean</div>
                    <div className="tabular mt-1.5 text-[28px] font-semibold leading-none text-[var(--status-ok)]">
                      {benchmark.polyglot.patchesVerifiedClean}/{benchmark.polyglot.patchesAttempted}
                    </div>
                    <div className="tabular mt-2 text-[11.5px] text-[var(--text-muted)]">Re-scanned in {benchmark.polyglot.durationMs} ms</div>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                  <div className="space-y-6 lg:col-span-7">
                    <section className="card overflow-hidden">
                      <div className="flex items-center justify-between border-b border-[var(--border-hairline)] px-6 py-4">
                        <h3 className="text-[14px] font-semibold">NovaPay verification matrix</h3>
                        <span className="tabular text-[12px] text-[var(--text-muted)]">{benchmark.novaPay.totalChecks} checks</span>
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-[12.5px]">
                          <thead className="border-b border-[var(--border-hairline)] text-[11.5px] text-[var(--text-muted)]">
                            <tr>
                              <th className="px-6 py-2.5 font-medium">Check</th>
                              <th className="px-4 py-2.5 font-medium">Reproduced</th>
                              <th className="px-4 py-2.5 font-medium">Blocked after fix</th>
                              <th className="px-6 py-2.5 text-right font-medium">Normal usage</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--border-hairline)]">
                            {(benchmark.novaPayChecks ?? []).map((row) => (
                              <tr key={row.id}>
                                <td className="px-6 py-3">
                                  <div className="font-medium text-[var(--text-primary)]">{PLAIN[row.id]?.title ?? row.id}</div>
                                  <div className="code mt-0.5 text-[11px] text-[var(--text-muted)]">{row.endpoint}</div>
                                </td>
                                <td className="px-4 py-3"><BoolMark ok={row.exploitedBefore} positiveLabel="Yes" negativeLabel="No" /></td>
                                <td className="px-4 py-3"><BoolMark ok={row.blockedAfter} positiveLabel="Blocked" negativeLabel="Open" /></td>
                                <td className="px-6 py-3 text-right"><BoolMark ok={row.regressionOk} positiveLabel="Passing" negativeLabel="Failed" /></td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </section>

                    <section className="card overflow-hidden">
                      <div className="flex items-center justify-between border-b border-[var(--border-hairline)] px-6 py-4">
                        <h3 className="text-[14px] font-semibold">Multi-framework fixture checks</h3>
                        <span className="text-[12px] text-[var(--text-muted)]">Express + FastAPI</span>
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-[12.5px]">
                          <thead className="border-b border-[var(--border-hairline)] text-[11.5px] text-[var(--text-muted)]">
                            <tr>
                              <th className="px-6 py-2.5 font-medium">Case</th>
                              <th className="px-4 py-2.5 font-medium">File</th>
                              <th className="px-4 py-2.5 font-medium">Result</th>
                              <th className="px-6 py-2.5 text-right font-medium">Patch check</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--border-hairline)]">
                            {(benchmark.polyglotChecks ?? []).map((row) => (
                              <tr key={`${row.cwe}-${row.file}`}>
                                <td className="px-6 py-3 font-medium text-[var(--text-primary)]">{row.label}</td>
                                <td className="code px-4 py-3 text-[11.5px] text-[var(--text-muted)]">{row.file}</td>
                                <td className="px-4 py-3">
                                  {row.controlFile ? (
                                    <BoolMark ok={!row.detected} positiveLabel="Clean (0 alerts)" negativeLabel="False positive" />
                                  ) : (
                                    <BoolMark ok={row.detected} positiveLabel="Detected" negativeLabel="Missed" />
                                  )}
                                </td>
                                <td className="px-6 py-3 text-right">
                                  {row.controlFile ? (
                                    <span className="text-[12px] text-[var(--text-muted)]">Not needed</span>
                                  ) : (
                                    <BoolMark ok={row.patchVerified} positiveLabel="Verified clean" negativeLabel="Review" />
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </section>
                  </div>

                  <div className="space-y-6 lg:col-span-5">
                    <section className="card p-6">
                      <h3 className="mb-4 text-[14px] font-semibold">Standards readiness mapping</h3>
                      <div className="space-y-5">
                        {benchmark.compliance.map((c) => (
                          <div key={c.standard}>
                            <div className="mb-1.5 flex flex-wrap items-baseline justify-between gap-2 text-[13px]">
                              <div>
                                <span className="font-semibold text-[var(--text-primary)]">{c.standard}</span>
                                <span className="ml-2 text-[12px] text-[var(--text-muted)]">{c.control}</span>
                              </div>
                              <span className="tabular font-semibold text-[var(--status-ok)]">{c.readinessPct}%</span>
                            </div>
                            <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--border-hairline)]">
                              <div className="h-full rounded-full bg-[var(--status-ok)] transition-all duration-500" style={{ width: `${c.readinessPct}%` }} />
                            </div>
                            <p className="mt-1.5 text-[12px] text-[var(--text-muted)]">{c.note}</p>
                          </div>
                        ))}
                      </div>
                    </section>

                    <section className="card p-6">
                      <h3 className="text-[14px] font-semibold">Included in Executive PDF</h3>
                      <p className="mt-0.5 text-[12.5px] text-[var(--text-muted)]">Ready to share with reviewers or leadership.</p>
                      <ul className="mt-4 space-y-2.5 text-[13px] text-[var(--text-secondary)]">
                        {[
                          "Overall risk reduction summary",
                          "Per-check replay and regression proof",
                          "Multi-framework accuracy and false-positive rate",
                          "Standards readiness breakdown and timestamps",
                        ].map((item) => (
                          <li key={item} className="flex items-center gap-2.5">
                            <Check className="h-4 w-4 shrink-0 text-[var(--status-ok)]" />
                            <span>{item}</span>
                          </li>
                        ))}
                      </ul>
                      <a href={`${API_BASE}/api/report/executive.pdf`} className="btn-outline mt-5 w-full">
                        <Download className="mr-1.5 h-3.5 w-3.5" /> Download Executive PDF
                      </a>
                    </section>
                  </div>
                </div>
              </>
            )}
          </div>
        )}

        {/* FLOW MAP */}
        {tab === "flow" && snap && (
          <div key="flow" className="panel-enter grid grid-cols-1 gap-6 lg:grid-cols-12">
            <GlossCard className="flex flex-col p-6 lg:col-span-8" maxTilt={1.1}>
              <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-[16px] font-semibold">Application request flow</h2>
                  <p className="text-[12.5px] text-[var(--text-muted)]">Select any route or data store to inspect its current status.</p>
                </div>
                <div className="flex gap-1 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-1">
                  {([["all", "All"], ["compromised", "Exposed"], ["hardened", "Fixed"]] as const).map(([id, lbl]) => (
                    <button
                      key={id}
                      onClick={() => setFlowFilter(id)}
                      className={`pill-squash rounded-lg px-3 py-1 text-[12px] font-medium ${flowFilter === id ? "pill-squash-pop" : ""}`}
                      style={{
                        background: flowFilter === id ? "var(--bg-subtle)" : "transparent",
                        color: flowFilter === id ? "var(--text-primary)" : "var(--text-muted)",
                      }}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>
              </div>
              <div className="flex flex-1 items-center rounded-xl bg-[var(--bg-canvas)] p-3">
                <FlowMap
                  nodes={graphNodes}
                  edges={graphEdges}
                  selectedNodeId={selectedNodeId}
                  flowFilter={flowFilter}
                  onSelectNode={(n) => {
                    setSelectedNodeId(n.id);
                    if (n.vulnId) setSelectedId(n.vulnId);
                  }}
                />
              </div>
              <div className="mt-4 flex flex-wrap items-center gap-5 text-[12px] text-[var(--text-muted)]">
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-white/30" /> Untested</span>
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full" style={{ background: "var(--status-alert)" }} /> Exposed</span>
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full" style={{ background: "var(--status-ok)" }} /> Fixed</span>
              </div>
            </GlossCard>

            <section className="card flex flex-col divide-y divide-[var(--border-hairline)] overflow-hidden lg:col-span-4">
              <div className="p-6">
                <h3 className="text-[14px] font-semibold">Service &amp; path summary</h3>
                <p className="mt-0.5 text-[12.5px] text-[var(--text-muted)]">{graphNodes.length} mapped nodes · {graphEdges.length} connections</p>
                {selectedNode && (
                  <div className="mt-4 rounded-xl bg-[var(--bg-canvas)] p-4">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[14px] font-semibold">{selectedNode.label}</span>
                      <span className="text-[11.5px] font-medium capitalize text-[var(--text-muted)]">{selectedNode.kind === "data" ? "Data store" : selectedNode.kind}</span>
                    </div>
                    <p className="mt-1.5 text-[12.5px] text-[var(--text-muted)]">
                      {selectedNode.vulnId
                        ? PLAIN[selectedNode.vulnId]?.desc
                        : selectedNode.kind === "entry"
                          ? "External requests entering the application across 6 protected routes."
                          : "Connected backend store protected when its upstream route is verified."}
                    </p>
                    {selectedNode.vulnId && (
                      <button
                        onClick={() => {
                          selectCheck(selectedNode.vulnId!, false);
                          setTab("overview");
                        }}
                        className="btn-outline mt-3 h-8 px-3 text-[12px]"
                      >
                        Open in inspector <ArrowRight className="ml-1.5 h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                )}
              </div>
              <div className="flex-1 overflow-y-auto p-4 lg:max-h-[520px]">
                {(["route", "data"] as const).map((kind) => (
                  <div key={kind} className="mb-4 last:mb-0">
                    <div className="mb-1.5 px-2 text-[11.5px] font-medium text-[var(--text-muted)]">
                      {kind === "route" ? "Application routes" : "Connected data stores"}
                    </div>
                    <div className="space-y-1">
                      {graphNodes.filter((n) => n.kind === kind).map((n) => {
                        const isSel = selectedNodeId === n.id;
                        const dot = n.status === "compromised" ? "var(--status-alert)" : n.status === "hardened" ? "var(--status-ok)" : "rgba(255,255,255,0.28)";
                        return (
                          <button
                            key={n.id}
                            onClick={() => setSelectedNodeId(n.id)}
                            className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-[12.5px] transition-colors"
                            style={{ background: isSel ? "var(--bg-elevated)" : "transparent" }}
                          >
                            <span className="flex items-center gap-2">
                              <span className="h-2 w-2 rounded-full" style={{ background: dot }} />
                              <span className="font-medium text-[var(--text-primary)]">{n.label}</span>
                            </span>
                            <span className="text-[11.5px] text-[var(--text-muted)]">
                              {n.status === "compromised" ? "Exposed" : n.status === "hardened" ? "Fixed" : "Untested"}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          </div>
        )}

        {/* HISTORY */}
        {tab === "history" && (
          <div key="history" className="panel-enter space-y-6">
            <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
              <div className="card p-5">
                <div className="text-[12px] text-[var(--text-muted)]">Total events</div>
                <div className="tabular mt-1.5 text-[28px] font-semibold leading-none">{ledger.length}</div>
              </div>
              <div className="card p-5">
                <div className="text-[12px] text-[var(--text-muted)]">Issues found</div>
                <div className="tabular mt-1.5 text-[28px] font-semibold leading-none" style={{ color: issueEvents > 0 ? "var(--status-alert)" : "var(--text-primary)" }}>{issueEvents}</div>
              </div>
              <div className="card p-5">
                <div className="text-[12px] text-[var(--text-muted)]">Fixes verified</div>
                <div className="tabular mt-1.5 text-[28px] font-semibold leading-none" style={{ color: fixEvents > 0 ? "var(--status-ok)" : "var(--text-primary)" }}>{fixEvents}</div>
              </div>
              <div className="card p-5">
                <div className="text-[12px] text-[var(--text-muted)]">Audit trail status</div>
                <div className="mt-1.5 text-[20px] font-semibold leading-tight" style={{ color: snap?.chainValid !== false ? "var(--status-ok)" : "var(--status-alert)" }}>
                  {ledger.length === 0 ? "Ready" : snap?.chainValid ? "Verified" : "Check needed"}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <section className="card p-6 lg:col-span-8">
                <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-[16px] font-semibold">Activity log</h2>
                    <p className="text-[12.5px] text-[var(--text-muted)]">{filtered.length} matching events</p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <ExpandableSearch value={historyQuery} onChange={setHistoryQuery} placeholder="Filter events" />
                    <div className="flex gap-1 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-canvas)] p-1">
                      {([["all", "All"], ["issues", "Issues"], ["fixes", "Fixes"], ["system", "System"]] as const).map(([id, label]) => (
                        <button
                          key={id}
                          onClick={() => setFilter(id)}
                          className={`pill-squash rounded-lg px-2.5 py-1 text-[12px] font-medium ${filter === id ? "pill-squash-pop" : ""}`}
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
                </div>

                {ledger.length === 0 ? (
                  <div className="rounded-xl bg-[var(--bg-canvas)] p-6">
                    <h3 className="text-[14px] font-semibold">No activity recorded yet</h3>
                    <p className="mt-1 text-[13px] text-[var(--text-muted)]">Complete any step below to start building your verifiable audit trail:</p>
                    <div className="mt-4 divide-y divide-[var(--border-hairline)]">
                      {[
                        { step: "1", title: "Run security checks", desc: "Tests all 6 routes, applies fixes, and verifies normal usage.", action: "Run now", onClick: () => void runChecks() },
                        { step: "2", title: "Scan a repository or API spec", desc: "Saves findings and dependency checks to your history.", action: "Open scanner", onClick: () => setTab("scan") },
                        { step: "3", title: "Review benchmark scorecard", desc: "Check measured recall, false-positive rate, and export PDF.", action: "Open benchmarks", onClick: () => setTab("benchmarks") },
                      ].map((row) => (
                        <div key={row.step} className="flex flex-wrap items-center justify-between gap-3 py-3.5">
                          <div className="flex items-start gap-3">
                            <span className="tabular flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-[var(--bg-subtle)] text-[11.5px] font-semibold text-[var(--text-primary)]">{row.step}</span>
                            <div>
                              <div className="text-[13.5px] font-medium text-[var(--text-primary)]">{row.title}</div>
                              <div className="text-[12px] text-[var(--text-muted)]">{row.desc}</div>
                            </div>
                          </div>
                          <button onClick={row.onClick} className="btn-outline h-8 px-3 text-[12px]">{row.action}</button>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : filtered.length === 0 ? (
                  <div className="rounded-xl bg-[var(--bg-canvas)] p-6 text-[13px] text-[var(--text-muted)]">
                    No events match your current filter.
                  </div>
                ) : (
                  <div className="divide-y divide-[var(--border-hairline)]">
                    {filtered.map((ev) => (
                      <div key={ev.seq} className="flex flex-wrap items-center justify-between gap-3 py-3.5 text-[13.5px]">
                        <div className="flex min-w-0 items-center gap-3">
                          <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: ev.team === "red" ? "var(--status-alert)" : ev.team === "blue" ? "var(--status-ok)" : "#9ca3af" }} />
                          <span>{cleanText(ev.summary)}</span>
                        </div>
                        <div className="tabular flex items-center gap-3 text-[12px] text-[var(--text-muted)]">
                          <span>{formatTime(ev.ts)}</span>
                          <span className="code text-[11px]" title={`Verification ID: ${ev.eventHash}`}>{ev.eventHash.slice(0, 8)}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="space-y-6 lg:col-span-4">
                <div className="card p-6">
                  <h3 className="text-[14px] font-semibold">Event breakdown</h3>
                  <div className="mt-4 space-y-3.5">
                    {[
                      { label: "Issues found", count: issueEvents, color: "var(--status-alert)" },
                      { label: "Fixes verified", count: fixEvents, color: "var(--status-ok)" },
                      { label: "System events", count: systemEvents, color: "#9ca3af" },
                    ].map((row) => {
                      const ratio = ledger.length > 0 ? Math.round((row.count / ledger.length) * 100) : 0;
                      return (
                        <div key={row.label}>
                          <div className="mb-1 flex items-center justify-between text-[12.5px]">
                            <span className="text-[var(--text-secondary)]">{row.label}</span>
                            <span className="tabular text-[var(--text-muted)]">{row.count}</span>
                          </div>
                          <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--border-hairline)]">
                            <div className="h-full rounded-full transition-all duration-500" style={{ width: `${ratio}%`, background: row.color }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                  <p className="mt-5 text-[12px] leading-relaxed text-[var(--text-muted)]">
                    Each event is linked to the previous record with a tamper-evident verification ID so changes can be audited later.
                  </p>
                </div>

                <div className="card p-6">
                  <h3 className="text-[14px] font-semibold">Quick exports</h3>
                  <div className="mt-3 space-y-2">
                    <a href={`${API_BASE}/api/report/executive.pdf`} className="btn-outline w-full justify-start">
                      <Download className="mr-2 h-3.5 w-3.5" /> Executive summary PDF
                    </a>
                    <button onClick={() => setTab("benchmarks")} className="btn-outline w-full justify-start">
                      <ArrowRight className="mr-2 h-3.5 w-3.5" /> View evaluation scorecard
                    </button>
                  </div>
                </div>
              </section>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
