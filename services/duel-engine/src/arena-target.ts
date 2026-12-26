import http from "node:http";
import path from "node:path";

/**
 * NovaPay Ledger Twin — STRICTLY LOOPBACK-ONLY (127.0.0.1) intentionally vulnerable
 * training microservice with hot-swappable Blue Team patch guards.
 * Uses 100% synthetic fake data and zero external network access.
 */

export type VulnId = "ZT-001" | "ZT-002" | "ZT-003" | "ZT-004" | "ZT-005" | "ZT-006";

export interface TwinState {
  users: Record<string, { id: string; name: string; role: "user" | "admin"; balance: number }>;
  invoices: Array<{ id: string; ownerId: string; amount: number; memo: string }>;
  transactions: Array<{ id: string; ownerId: string; merchant: string; amount: number; note: string }>;
  patches: Record<VulnId, boolean>;
  fakeFiles: Record<string, string>;
}

const TOKENS: Record<string, string> = {
  "tok-alice": "alice",
  "tok-bob": "bob",
  "tok-admin": "admin",
};

function freshState(): TwinState {
  return {
    users: {
      alice: { id: "alice", name: "Alice Rao", role: "user", balance: 1200 },
      bob: { id: "bob", name: "Bob Shah", role: "user", balance: 100 },
      admin: { id: "admin", name: "Ops Admin", role: "admin", balance: 50000 },
    },
    invoices: [
      { id: "inv-1001", ownerId: "alice", amount: 9400, memo: "CONFIDENTIAL: Wire IBAN GB29-XXXX-8841 Q4 Merger" },
      { id: "inv-2002", ownerId: "bob", amount: 120, memo: "Cloud Sandbox Receipt #2002" },
    ],
    transactions: [
      { id: "tx-1", ownerId: "alice", merchant: "AWS Payroll", amount: 4200, note: "exec-bonus-q4" },
      { id: "tx-2", ownerId: "alice", merchant: "Meridian Legal", amount: 1850, note: "patent-filing-secret" },
      { id: "tx-3", ownerId: "bob", merchant: "Coffee Roasters", amount: 12, note: "espresso" },
    ],
    patches: {
      "ZT-001": false,
      "ZT-002": false,
      "ZT-003": false,
      "ZT-004": false,
      "ZT-005": false,
      "ZT-006": false,
    },
    fakeFiles: {
      "statement-bob.txt": "NovaPay Synthetic Statement for Bob Shah — Balance: $100.00",
      "statement-alice.txt": "NovaPay Synthetic Statement for Alice Rao — Balance: $1200.00",
      "../../etc/secrets.env": "SIMULATED_DB_PASS=FAKE_TWIN_SECRET_991\nSIMULATED_JWT_KEY=FAKE_SIGNING_KEY_DO_NOT_USE",
    },
  };
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    let raw = "";
    req.on("data", (c) => {
      raw += c;
      if (raw.length > 64_000) req.destroy();
    });
    req.on("end", () => {
      try {
        resolve(raw ? (JSON.parse(raw) as Record<string, unknown>) : {});
      } catch {
        resolve({});
      }
    });
  });
}

function sendJson(res: http.ServerResponse, code: number, body: unknown): void {
  res.writeHead(code, {
    "Content-Type": "application/json",
    "X-ZeroTrust-Twin": "TRAINING_TWIN_ONLY",
  });
  res.end(JSON.stringify(body));
}

export interface ArenaTwinHandle {
  url: string;
  state: TwinState;
  reset(): void;
  setPatch(id: VulnId, enabled: boolean): void;
  resetWallets(): void;
  close(): Promise<void>;
}

export async function startArenaTwin(port = 4101): Promise<ArenaTwinHandle> {
  let state = freshState();
  // Per-user async mutex used when Blue Team patch ZT-003 is enabled
  const refundLocks = new Map<string, Promise<void>>();

  async function withUserLock<T>(userId: string, fn: () => Promise<T>): Promise<T> {
    const prev = refundLocks.get(userId) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((r) => (release = r));
    refundLocks.set(userId, prev.then(() => next));
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);
    const p = parsedUrl.pathname;
    const method = req.method ?? "GET";
    const authHeader = (req.headers.authorization ?? "").replace(/^Bearer\s+/i, "").trim();
    const currentUserId = TOKENS[authHeader];
    const currentUser = currentUserId ? state.users[currentUserId] : undefined;

    if (p === "/healthz") {
      return sendJson(res, 200, { status: "ok", twin: "NovaPay Ledger", patches: state.patches });
    }

    if (!currentUser) {
      return sendJson(res, 401, { error: "unauthorized" });
    }

    // ZT-001: IDOR (Broken Object Level Authorization, CWE-639)
    const invMatch = /^\/api\/invoices\/([^/]+)$/.exec(p);
    if (invMatch && method === "GET") {
      const inv = state.invoices.find((i) => i.id === invMatch[1]);
      if (!inv) return sendJson(res, 404, { error: "not_found" });
      if (state.patches["ZT-001"] && inv.ownerId !== currentUser.id && currentUser.role !== "admin") {
        return sendJson(res, 403, { error: "forbidden_object_ownership" });
      }
      return sendJson(res, 200, inv);
    }

    // ZT-002: SQL/Query Injection Filter Bypass (CWE-89 simulation with real parser semantics)
    if (p === "/api/transactions/search" && method === "GET") {
      const q = parsedUrl.searchParams.get("q") ?? "";
      if (state.patches["ZT-002"]) {
        // Safe parameterized exact substring match scoped strictly to currentUser
        const rows = state.transactions.filter(
          (t) =>
            (t.ownerId === currentUser.id || currentUser.role === "admin") &&
            (t.merchant.toLowerCase().includes(q.toLowerCase()) || t.note.toLowerCase().includes(q.toLowerCase())),
        );
        return sendJson(res, 200, { queryMode: "parameterized", count: rows.length, rows });
      }
      // Vulnerable string-interpolated predicate simulation: accepts `' OR 1=1 --` tautology
      const hasTautology = /'\s*or\s+1\s*=\s*1/i.test(q);
      const rows = hasTautology
        ? state.transactions
        : state.transactions.filter(
            (t) =>
              t.ownerId === currentUser.id &&
              (t.merchant.toLowerCase().includes(q.toLowerCase()) || t.note.toLowerCase().includes(q.toLowerCase())),
          );
      return sendJson(res, 200, {
        queryMode: "raw_string_concat",
        sqlPreview: `SELECT * FROM tx WHERE owner='${currentUser.id}' AND note LIKE '%${q}%'`,
        count: rows.length,
        rows,
      });
    }

    // ZT-003: Race Condition / Double-Spend TOCTOU (CWE-362)
    if (p === "/api/wallet/refund" && method === "POST") {
      const body = await readJsonBody(req);
      const amount = Number(body.amount ?? 0);
      if (!Number.isFinite(amount) || amount <= 0) return sendJson(res, 400, { error: "invalid_amount" });

      const executeRefund = async () => {
        if (currentUser.balance < amount) {
          return sendJson(res, 409, { error: "insufficient_balance", balance: currentUser.balance });
        }
        // Artificial async DB read/write window exposing TOCTOU race when unpatched
        await new Promise((r) => setTimeout(r, 28));
        currentUser.balance -= amount;
        return sendJson(res, 200, { status: "refunded", amount, balanceAfter: currentUser.balance });
      };

      if (state.patches["ZT-003"]) {
        return withUserLock(currentUser.id, executeRefund);
      }
      return executeRefund();
    }

    // ZT-004: Privilege Escalation via Mass Assignment (CWE-915)
    if (p === "/api/users/me" && method === "PATCH") {
      const body = await readJsonBody(req);
      if (state.patches["ZT-004"]) {
        // Strict allowlist: only `name` is user-editable (never `role` or `balance`)
        if (typeof body.name === "string" && body.name.trim()) {
          currentUser.name = body.name.trim().slice(0, 80);
        }
        return sendJson(res, 200, { user: currentUser, allowlistApplied: true });
      }
      // Vulnerable spread assignment allows role/balance tampering!
      Object.assign(currentUser, body);
      return sendJson(res, 200, { user: currentUser, allowlistApplied: false });
    }

    // Privileged admin vault (target for multi-step exploit chain ZT-004 -> Admin Vault!)
    if (p === "/api/admin/vault" && method === "GET") {
      if (currentUser.role !== "admin") return sendJson(res, 403, { error: "admin_required" });
      return sendJson(res, 200, {
        vaultStatus: "EXPOSED_TO_CALLER",
        syntheticApiKey: "FAKE-VAULT-MASTER-TOKEN-7741",
        accountsCount: Object.keys(state.users).length,
      });
    }

    // ZT-005: Reflected XSS (CWE-79)
    if (p === "/api/receipts/render" && method === "GET") {
      const note = parsedUrl.searchParams.get("note") ?? "Thank you";
      const safeNote = state.patches["ZT-005"] ? escapeHtml(note) : note;
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "X-ZeroTrust-Twin": "TRAINING_TWIN_ONLY",
        ...(state.patches["ZT-005"] ? { "Content-Security-Policy": "default-src 'none'" } : {}),
      });
      res.end(`<html><body><h3>NovaPay Receipt</h3><p>${safeNote}</p></body></html>`);
      return;
    }

    // ZT-006: Path Traversal (CWE-22)
    if (p === "/api/exports/file" && method === "GET") {
      const name = parsedUrl.searchParams.get("name") ?? "";
      if (state.patches["ZT-006"]) {
        const normalized = path.posix.normalize(name);
        if (normalized.includes("..") || path.posix.isAbsolute(normalized) || !normalized.startsWith("statement-")) {
          return sendJson(res, 400, { error: "invalid_export_path" });
        }
        const content = state.fakeFiles[normalized];
        if (!content) return sendJson(res, 404, { error: "file_not_found" });
        return sendJson(res, 200, { file: normalized, content });
      }
      const content = state.fakeFiles[name];
      if (!content) return sendJson(res, 404, { error: "file_not_found" });
      return sendJson(res, 200, { file: name, content });
    }

    return sendJson(res, 404, { error: "route_not_found" });
  });

  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${port}`,
    get state() {
      return state;
    },
    reset() {
      state = freshState();
      refundLocks.clear();
    },
    setPatch(id: VulnId, enabled: boolean) {
      state.patches[id] = enabled;
    },
    resetWallets() {
      state.users.bob.balance = 100;
      state.users.bob.role = "user";
    },
    close() {
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}
