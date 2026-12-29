import type { ScanRecord } from "../infrastructure/scan-repository.js";

function toSarifLevel(severity: string): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function exportScanToSarif(scan: ScanRecord): Record<string, unknown> {
  const uniqueRules = new Map<string, { id: string; name: string; shortDescription: { text: string }; help: { text: string } }>();
  for (const f of scan.findings) {
    if (!uniqueRules.has(f.findingKey)) {
      uniqueRules.set(f.findingKey, {
        id: f.cwe ?? f.cveId ?? f.findingKey,
        name: f.title,
        shortDescription: { text: f.title },
        help: { text: `${f.description}\n\nRemediation: ${f.remediation}` },
      });
    }
  }

  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ZeroTrust Twin",
            version: "0.2.0",
            rules: [...uniqueRules.values()],
          },
        },
        results: scan.findings.map((f) => {
          const [fileUri, lineStr] = f.location.split(":");
          const startLine = Number(lineStr) || 1;
          return {
            ruleId: f.cwe ?? f.cveId ?? f.findingKey,
            level: toSarifLevel(f.severity),
            message: { text: `${f.title}: ${f.description}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: fileUri || f.location },
                  region: { startLine },
                },
              },
            ],
            properties: {
              cvss: f.cvss,
              category: f.category,
              remediation: f.remediation,
            },
          };
        }),
      },
    ],
  };
}

export function exportScanToMarkdown(scan: ScanRecord): string {
  const lines: string[] = [
    `# ZeroTrust Twin — Security Audit Report`,
    ``,
    `- **Target:** ${scan.targetName} (\`${scan.sourceType}\`)`,
    `- **Scan ID:** \`${scan.id}\``,
    `- **Timestamp:** ${scan.createdAt}`,
    `- **Max Risk Score:** **${scan.maxCvss.toFixed(1)}**`,
    `- **Findings:** ${scan.totalFindings} (${scan.criticalCount} critical, ${scan.highCount} high)`,
    `- **Endpoints Discovered:** ${scan.routesDiscovered.length}`,
    `- **Dependencies Checked (OSV.dev):** ${scan.dependenciesChecked}`,
    ``,
    `## Findings`,
    ``,
  ];

  if (!scan.findings.length) {
    lines.push("No issues detected during this scan.");
  } else {
    for (const f of scan.findings) {
      lines.push(`### [${f.severity.toUpperCase()} · ${f.cvss.toFixed(1)}] ${f.title}`);
      lines.push(`- **Location:** \`${f.location}\``);
      if (f.cwe) lines.push(`- **Classification:** ${f.cwe}`);
      if (f.cveId) lines.push(`- **Advisory:** ${f.cveId}`);
      lines.push(`- **Detail:** ${f.description}`);
      if (f.evidence) lines.push(`- **Evidence:** \`${f.evidence}\``);
      lines.push(`- **Recommended Fix:** ${f.remediation}`);
      lines.push(``);
    }
  }
  return lines.join("\n");
}
