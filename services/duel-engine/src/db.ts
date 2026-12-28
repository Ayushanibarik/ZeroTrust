import { randomUUID } from "node:crypto";
import pg from "pg";

export interface ScanFindingRecord {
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
  manifestPath?: string;
  fixedVersion?: string;
}

export interface ScanRecord {
  id: string;
  sourceType: "twin" | "repo" | "openapi" | "dynamic";
  targetName: string;
  status: "running" | "completed" | "failed";
  maxCvss: number;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  routesDiscovered: string[];
  dependenciesChecked: number;
  findings: ScanFindingRecord[];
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

export interface ScanStore {
  mode: "postgres" | "memory_fallback";
  saveScan(scan: Omit<ScanRecord, "id" | "createdAt">): Promise<ScanRecord>;
  getScan(id: string): Promise<ScanRecord | null>;
  listScans(limit?: number): Promise<ScanRecord[]>;
  close(): Promise<void>;
}

class MemoryScanStore implements ScanStore {
  mode: "memory_fallback" = "memory_fallback";
  private scans: ScanRecord[] = [];

  async saveScan(input: Omit<ScanRecord, "id" | "createdAt">): Promise<ScanRecord> {
    const rec: ScanRecord = { ...input, id: randomUUID(), createdAt: new Date().toISOString() };
    this.scans.unshift(rec);
    if (this.scans.length > 50) this.scans.pop();
    return rec;
  }

  async getScan(id: string): Promise<ScanRecord | null> {
    return this.scans.find((s) => s.id === id) ?? null;
  }

  async listScans(limit = 20): Promise<ScanRecord[]> {
    return this.scans.slice(0, limit);
  }

  async close(): Promise<void> {}
}

class PostgresScanStore implements ScanStore {
  mode: "postgres" = "postgres";
  constructor(private readonly pool: pg.Pool) {}

  async saveScan(input: Omit<ScanRecord, "id" | "createdAt">): Promise<ScanRecord> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const projRes = await client.query(
        `INSERT INTO projects (name, source_type, target_ref)
         VALUES ($1, $2, $3)
         ON CONFLICT (source_type, target_ref) DO UPDATE SET name = EXCLUDED.name
         RETURNING id`,
        [input.targetName, input.sourceType, input.targetName],
      );
      const projectId = (projRes.rows[0] as { id: string }).id;
      const summary = {
        routesDiscovered: input.routesDiscovered,
        dependenciesChecked: input.dependenciesChecked,
      };
      const scanRes = await client.query(
        `INSERT INTO scans (project_id, source_type, target_name, status, max_cvss, total_findings, critical_count, high_count, summary_json)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
         RETURNING id, created_at`,
        [
          projectId,
          input.sourceType,
          input.targetName,
          input.status,
          input.maxCvss,
          input.totalFindings,
          input.criticalCount,
          input.highCount,
          JSON.stringify(summary),
        ],
      );
      const row = scanRes.rows[0] as { id: string; created_at: Date };

      for (const f of input.findings) {
        await client.query(
          `INSERT INTO scan_findings (scan_id, finding_key, category, title, severity, cvss, location, description, evidence, remediation, cwe, cve_id)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
          [
            row.id,
            f.findingKey,
            f.category,
            f.title,
            f.severity,
            f.cvss,
            f.location,
            f.description,
            f.evidence ?? null,
            f.remediation,
            f.cwe ?? null,
            f.cveId ?? null,
          ],
        );
      }
      await client.query("COMMIT");
      return { ...input, id: row.id, createdAt: row.created_at.toISOString() };
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async getScan(id: string): Promise<ScanRecord | null> {
    const sRes = await this.pool.query("SELECT * FROM scans WHERE id = $1", [id]);
    const s = sRes.rows[0] as
      | {
          id: string;
          source_type: ScanRecord["sourceType"];
          target_name: string;
          status: ScanRecord["status"];
          max_cvss: number;
          total_findings: number;
          critical_count: number;
          high_count: number;
          summary_json: { routesDiscovered?: string[]; dependenciesChecked?: number };
          created_at: Date;
        }
      | undefined;
    if (!s) return null;
    const fRes = await this.pool.query("SELECT * FROM scan_findings WHERE scan_id = $1 ORDER BY cvss DESC", [id]);
    return {
      id: s.id,
      sourceType: s.source_type,
      targetName: s.target_name,
      status: s.status,
      maxCvss: s.max_cvss,
      totalFindings: s.total_findings,
      criticalCount: s.critical_count,
      highCount: s.high_count,
      routesDiscovered: s.summary_json?.routesDiscovered ?? [],
      dependenciesChecked: s.summary_json?.dependenciesChecked ?? 0,
      findings: fRes.rows.map((r: Record<string, unknown>) => ({
        findingKey: String(r.finding_key),
        category: r.category as ScanFindingRecord["category"],
        title: String(r.title),
        severity: r.severity as ScanFindingRecord["severity"],
        cvss: Number(r.cvss),
        location: String(r.location),
        description: String(r.description),
        evidence: r.evidence ? String(r.evidence) : undefined,
        remediation: String(r.remediation),
        cwe: r.cwe ? String(r.cwe) : undefined,
        cveId: r.cve_id ? String(r.cve_id) : undefined,
      })),
      createdAt: s.created_at.toISOString(),
    };
  }

  async listScans(limit = 20): Promise<ScanRecord[]> {
    const r = await this.pool.query("SELECT id FROM scans ORDER BY created_at DESC LIMIT $1", [limit]);
    const out: ScanRecord[] = [];
    for (const row of r.rows as Array<{ id: string }>) {
      const full = await this.getScan(row.id);
      if (full) out.push(full);
    }
    return out;
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}

export async function createScanStore(): Promise<ScanStore> {
  const dbUrl = process.env.DATABASE_URL ?? "postgres://zerotrust:zerotrust@127.0.0.1:5433/zerotrust";
  try {
    const pool = new pg.Pool({ connectionString: dbUrl, connectionTimeoutMillis: 1500, max: 10 });
    await pool.query("SELECT 1");
    console.log(JSON.stringify({ service: "zerotrust-duel-engine", storage: "postgres", port: 5433 }));
    return new PostgresScanStore(pool);
  } catch {
    console.log(JSON.stringify({ service: "zerotrust-duel-engine", storage: "memory_fallback" }));
    return new MemoryScanStore();
  }
}
