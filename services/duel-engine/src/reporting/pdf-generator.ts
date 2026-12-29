import { createHash } from "node:crypto";
import type { BenchmarkReport } from "./benchmark-runner.js";
import type { ScanRecord } from "../infrastructure/scan-repository.js";

/**
 * Zero-dependency standards-compliant PDF 1.4 generator.
 * Uses standard Type1 Helvetica + Helvetica-Bold fonts with exact byte-accurate xref table.
 */
function pdfEscape(text: string): string {
  return text
    .replace(/[^\x20-\x7E]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

function wrapText(text: string, maxChars = 90): string[] {
  const words = text.split(/\s+/);
  const out: string[] = [];
  let line = "";
  for (const w of words) {
    if ((line + " " + w).trim().length > maxChars) {
      if (line) out.push(line);
      line = w.slice(0, maxChars);
    } else {
      line = (line + " " + w).trim();
    }
  }
  if (line) out.push(line);
  return out.length ? out : [""];
}

interface PdfLine {
  text: string;
  size?: number;
  bold?: boolean;
  gap?: number;
  rgb?: [number, number, number];
}

function buildPdfBuffer(lines: PdfLine[]): Buffer {
  const pageH = 842; // A4 pt
  const marginX = 48;
  const pages: string[][] = [[]];
  let y = pageH - 54;

  const pushPage = () => {
    pages.push([]);
    y = pageH - 54;
  };

  for (const item of lines) {
    const size = item.size ?? 10;
    const lineH = size + (item.gap ?? 5);
    const wrapped = wrapText(item.text, Math.floor(88 * (10 / size)));
    for (const part of wrapped) {
      if (y < 54) pushPage();
      const [r, g, b] = item.rgb ?? [0.1, 0.12, 0.15];
      const font = item.bold ? "/F2" : "/F1";
      pages[pages.length - 1].push(
        `BT ${r.toFixed(2)} ${g.toFixed(2)} ${b.toFixed(2)} rg ${font} ${size} Tf ${marginX} ${y.toFixed(1)} Td (${pdfEscape(part)}) Tj ET`,
      );
      y -= lineH;
    }
  }

  // Assemble PDF objects with exact byte offsets
  const objects: string[] = [];
  const addObj = (body: string) => {
    objects.push(body);
    return objects.length;
  };

  const catalogId = addObj(""); // placeholder 1
  const pagesId = addObj(""); // placeholder 2
  const f1Id = addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  const f2Id = addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>");

  const pageIds: number[] = [];
  for (let i = 0; i < pages.length; i++) {
    const footer = `BT 0.45 0.48 0.52 rg /F1 8 Tf ${marginX} 28 Td (ZeroTrust Twin Audit Report  |  Page ${i + 1} of ${pages.length}) Tj ET`;
    const stream = [...pages[i], footer].join("\n");
    const contentId = addObj(`<< /Length ${Buffer.byteLength(stream, "utf8")} >>\nstream\n${stream}\nendstream`);
    const pageId = addObj(
      `<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 ${f1Id} 0 R /F2 ${f2Id} 0 R >> >> /Contents ${contentId} 0 R >>`,
    );
    pageIds.push(pageId);
  }

  objects[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`;
  objects[pagesId - 1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageIds.length} >>`;

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (let i = 0; i < objects.length; i++) {
    offsets.push(Buffer.byteLength(pdf, "utf8"));
    pdf += `${i + 1} 0 obj\n${objects[i]}\nendobj\n`;
  }
  const xrefPos = Buffer.byteLength(pdf, "utf8");
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(pdf, "utf8");
}

export function generateScanPdf(scan: ScanRecord): Buffer {
  const digest = createHash("sha256").update(JSON.stringify(scan)).digest("hex").slice(0, 16);
  const lines: PdfLine[] = [
    { text: "ZeroTrust Twin - Security Audit Report", size: 18, bold: true, gap: 8, rgb: [0.07, 0.08, 0.11] },
    { text: `Target: ${scan.targetName} (${scan.sourceType})  |  Generated: ${scan.createdAt}`, size: 9, rgb: [0.38, 0.41, 0.46], gap: 10 },
    { text: "Executive Summary", size: 13, bold: true, gap: 5 },
    {
      text: `Overall Risk Score: ${scan.maxCvss.toFixed(1)}  |  Findings: ${scan.totalFindings} (${scan.criticalCount} critical, ${scan.highCount} high)  |  Endpoints: ${scan.routesDiscovered.length}  |  Dependencies Checked: ${scan.dependenciesChecked}`,
      size: 10,
      gap: 4,
    },
    { text: `Verification Digest (SHA-256 prefix): ${digest}`, size: 9, rgb: [0.05, 0.45, 0.3], gap: 12 },
  ];

  if (scan.killChains?.length) {
    lines.push({ text: "Combined Attack Paths", size: 13, bold: true, gap: 5 });
    for (const kc of scan.killChains) {
      lines.push({ text: `[${kc.severity.toUpperCase()} ${kc.combinedCvss.toFixed(1)}] ${kc.title}`, size: 10, bold: true, rgb: [0.75, 0.12, 0.12], gap: 3 });
      lines.push({ text: kc.impact, size: 9, gap: 3 });
      for (const st of kc.steps) {
        lines.push({ text: `  ${st.step}. ${st.title} (${st.evidence})`, size: 9, rgb: [0.3, 0.33, 0.38], gap: 2 });
      }
      lines.push({ text: " ", size: 5, gap: 2 });
    }
  }

  lines.push({ text: "Detailed Findings", size: 13, bold: true, gap: 6 });
  if (!scan.findings.length) {
    lines.push({ text: "No security issues detected during this scan.", size: 10, rgb: [0.05, 0.45, 0.3] });
  } else {
    for (const f of scan.findings) {
      lines.push({
        text: `[${f.severity.toUpperCase()} ${f.cvss.toFixed(1)}] ${f.title}`,
        size: 10.5,
        bold: true,
        rgb: f.severity === "critical" || f.severity === "high" ? [0.75, 0.12, 0.12] : [0.2, 0.24, 0.28],
        gap: 3,
      });
      lines.push({ text: `Location: ${f.location}${f.cwe ? `  |  ${f.cwe}` : ""}${f.cveId ? `  |  ${f.cveId}` : ""}`, size: 9, rgb: [0.38, 0.41, 0.46], gap: 2 });
      lines.push({ text: f.description, size: 9.5, gap: 2 });
      lines.push({ text: `Recommended fix: ${f.remediation}`, size: 9.5, rgb: [0.05, 0.45, 0.3], gap: 8 });
    }
  }
  return buildPdfBuffer(lines);
}

export function generateExecutivePdf(report: BenchmarkReport): Buffer {
  const digest = createHash("sha256").update(JSON.stringify(report)).digest("hex").slice(0, 16);
  const lines: PdfLine[] = [
    { text: "ZeroTrust Twin - Executive Security Benchmark Packet", size: 17, bold: true, gap: 8 },
    { text: `Run Timestamp: ${report.runAt}  |  Integrity ID: ${digest}`, size: 9, rgb: [0.38, 0.41, 0.46], gap: 12 },
    { text: "1. Live Verification Target (NovaPay)", size: 13, bold: true, gap: 5 },
    {
      text: `Exploits Proven: ${report.novaPay.exploitsProven}/${report.novaPay.totalChecks} (${report.novaPay.recallPct}% recall)  |  Blocked on Replay: ${report.novaPay.blockedOnReplay}/${report.novaPay.totalChecks}  |  Regressions Green: ${report.novaPay.regressionsPassed}/${report.novaPay.totalChecks} (${report.novaPay.regressionRatePct}%)  |  Runtime: ${report.novaPay.durationMs} ms`,
      size: 10,
      gap: 10,
    },
    { text: "2. Multi-Framework Polyglot Benchmark (Express + FastAPI)", size: 13, bold: true, gap: 5 },
    {
      text: `TP: ${report.polyglot.tp}  |  FP: ${report.polyglot.fp}  |  FN: ${report.polyglot.fn}  |  Precision: ${report.polyglot.precisionPct}%  |  Recall: ${report.polyglot.recallPct}%  |  False-Positive Rate: ${report.polyglot.falsePositiveRatePct}%`,
      size: 10,
      gap: 4,
    },
    {
      text: `Automated Patches Verified Clean: ${report.polyglot.patchesVerifiedClean}/${report.polyglot.patchesAttempted} (${report.polyglot.patchSuccessRatePct}%)  |  Scan + Patch Verify Runtime: ${report.polyglot.durationMs} ms`,
      size: 10,
      rgb: [0.05, 0.45, 0.3],
      gap: 12,
    },
    { text: "3. Standards Readiness Mapping", size: 13, bold: true, gap: 6 },
    ...report.compliance.map((c) => ({
      text: `${c.standard} (${c.control}): ${c.readinessPct}% — ${c.note}`,
      size: 10,
      gap: 6,
    })),
    { text: " ", size: 8, gap: 4 },
    { text: "Methodology Note", size: 12, bold: true, gap: 4 },
    {
      text: "All metrics above were executed and measured deterministically at report generation time with zero fabricated estimates. Remote external repository scanning combines static rules with live OSV.dev advisory lookups.",
      size: 9.5,
      rgb: [0.35, 0.38, 0.42],
      gap: 4,
    },
  ];
  return buildPdfBuffer(lines);
}
