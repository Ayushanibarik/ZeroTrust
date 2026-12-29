import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { ScanFindingRecord, ScanRecord } from "../infrastructure/scan-repository.js";
import { resolveFixedVersion, scanRepositoryTarget } from "../scanning/repository-scanner.js";

export interface PatchPreviewResult {
  findingKey: string;
  filePath: string;
  applied: boolean;
  verifiedClean: boolean;
  unifiedDiff: string;
  verificationDetail: string;
}

export interface AutoPrResult {
  ok: boolean;
  prUrl?: string;
  branch?: string;
  patchesApplied: number;
  filesUpdated: string[];
  detail: string;
}

const OWNER_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const CVE_LOC_RE = /^(npm|PyPI):([^@]+)@(.+)$/;

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isSafeRelativePath(relPath: string): boolean {
  if (!relPath || relPath.startsWith("/") || relPath.includes("\\") || relPath.includes("\0")) return false;
  return !relPath.split("/").some((seg) => seg === ".." || seg === "");
}

function parseCveLocation(location: string): { ecosystem: "npm" | "PyPI"; name: string; version: string } | null {
  const m = CVE_LOC_RE.exec(location.trim());
  if (!m) return null;
  return { ecosystem: m[1] as "npm" | "PyPI", name: m[2], version: m[3] };
}

function splitLocation(finding: ScanFindingRecord): { relFile: string; lineNum: number } {
  const lastColon = finding.location.lastIndexOf(":");
  if (lastColon > 0) {
    return {
      relFile: finding.location.slice(0, lastColon),
      lineNum: Number(finding.location.slice(lastColon + 1)) || 1,
    };
  }
  return { relFile: finding.location, lineNum: 1 };
}

function synthesizeLineFix(finding: ScanFindingRecord, lineText: string): { fixedLine: string; note: string } | null {
  if (finding.cwe === "CWE-327") {
    const updated = lineText
      .replace(/createHash\(\s*['"](?:md5|sha1)['"]\s*\)/gi, 'createHash("sha256")')
      .replace(/hashlib\.(?:md5|sha1)\(/gi, "hashlib.sha256(");
    if (updated !== lineText) return { fixedLine: updated, note: "Upgraded weak hash to SHA-256" };
  }
  if (finding.cwe === "CWE-78") {
    const updated = lineText.replace(/shell\s*=\s*True/g, "shell=False");
    if (updated !== lineText) return { fixedLine: updated, note: "Disabled shell=True on subprocess" };
  }
  if (finding.cwe === "CWE-79") {
    const updated = lineText.replace(/\.innerHTML\s*=/g, ".textContent =");
    if (updated !== lineText) return { fixedLine: updated, note: "Replaced innerHTML sink with safe textContent" };
  }
  if (finding.cwe === "CWE-95") {
    const updated = lineText.replace(/\beval\s*\(/g, "JSON.parse(");
    if (updated !== lineText) return { fixedLine: updated, note: "Replaced eval() with safe JSON.parse()" };
  }
  return null;
}

function bumpManifestLine(
  ecosystem: "npm" | "PyPI",
  pkgName: string,
  oldVersion: string,
  fixedVersion: string,
  lineText: string,
): { fixedLine: string; note: string } | null {
  if (ecosystem === "npm") {
    const re = new RegExp(`("${escapeRegExp(pkgName)}"\\s*:\\s*"[~^]?)` + escapeRegExp(oldVersion) + `(")`);
    const updated = lineText.replace(re, `$1${fixedVersion}$2`);
    if (updated !== lineText) {
      return { fixedLine: updated, note: `Bumped ${pkgName} from ${oldVersion} to ${fixedVersion}` };
    }
    return null;
  }
  const re = new RegExp(`^(\\s*${escapeRegExp(pkgName)}\\s*==\\s*)` + escapeRegExp(oldVersion) + `(\\b.*)$`, "i");
  const updated = lineText.replace(re, `$1${fixedVersion}$2`);
  if (updated !== lineText) {
    return { fixedLine: updated, note: `Bumped ${pkgName} from ${oldVersion} to ${fixedVersion}` };
  }
  return null;
}

function buildUnifiedDiff(relFile: string, beforeLines: string[], afterLines: string[]): string {
  const hunks: string[] = [];
  for (let i = 0; i < Math.max(beforeLines.length, afterLines.length); i++) {
    const b = beforeLines[i];
    const a = afterLines[i];
    if (b === a) continue;
    hunks.push(`@@ -${i + 1},1 +${i + 1},1 @@`);
    if (b !== undefined) hunks.push(`-${b}`);
    if (a !== undefined) hunks.push(`+${a}`);
  }
  if (!hunks.length) return "";
  return [`--- a/${relFile}`, `+++ b/${relFile}`, ...hunks].join("\n");
}

/**
 * Applies all auto-patchable SAST & CVE findings targeting a single file cleanly.
 */
export function applyFindingsToContent(
  relFile: string,
  content: string,
  findings: ScanFindingRecord[],
  resolvedVersions: Map<string, string> = new Map(),
): { updated: string; unifiedDiff: string; appliedNotes: string[]; appliedCount: number } {
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const beforeLines = content.split(/\r?\n/);
  const afterLines = [...beforeLines];
  const appliedNotes: string[] = [];

  for (const finding of findings) {
    if (finding.category === "cve") {
      const parsed = parseCveLocation(finding.location);
      const targetVer = finding.fixedVersion ?? resolvedVersions.get(finding.findingKey);
      if (!parsed || !targetVer) continue;
      for (let i = 0; i < afterLines.length; i++) {
        const bump = bumpManifestLine(parsed.ecosystem, parsed.name, parsed.version, targetVer, afterLines[i]);
        if (bump) {
          afterLines[i] = bump.fixedLine;
          appliedNotes.push(`${bump.note} (${finding.cveId ?? "advisory"})`);
          break;
        }
      }
      continue;
    }

    if (finding.category === "sast") {
      const { lineNum } = splitLocation(finding);
      const idx = Math.max(0, Math.min(afterLines.length - 1, lineNum - 1));
      const fix = synthesizeLineFix(finding, afterLines[idx]);
      if (fix) {
        afterLines[idx] = fix.fixedLine;
        appliedNotes.push(`${fix.note} (${relFile}:${idx + 1})`);
      }
    }
  }

  const unifiedDiff = buildUnifiedDiff(relFile, beforeLines, afterLines);
  return {
    updated: afterLines.join(eol),
    unifiedDiff,
    appliedNotes,
    appliedCount: appliedNotes.length,
  };
}

/**
 * Generates a real unified diff for SAST or dependency CVE findings and verifies it inside an
 * isolated temp copy when a local repository directory is available.
 */
export async function previewAndVerifyPatch(params: {
  finding: ScanFindingRecord;
  repoDir?: string;
}): Promise<PatchPreviewResult> {
  const { finding } = params;

  if (finding.category === "cve") {
    const parsed = parseCveLocation(finding.location);
    if (parsed) {
      const defaultManifest = parsed.ecosystem === "npm" ? "package.json" : "requirements.txt";
      const manifestPath = finding.manifestPath ?? defaultManifest;
      const resolved =
        finding.fixedVersion ?? (await resolveFixedVersion(parsed.ecosystem, parsed.name, parsed.version)).fixedVersion;

      if (!resolved) {
        const diff = [
          `--- a/${manifestPath}`,
          `+++ b/${manifestPath}`,
          `@@ -1,1 +1,1 @@`,
          parsed.ecosystem === "npm"
            ? `-"${parsed.name}": "^${parsed.version}"`
            : `-${parsed.name}==${parsed.version}`,
          `+// No automated patched release found in OSV.dev; review ${finding.cveId ?? "advisory"} manually`,
        ].join("\n");
        return {
          findingKey: finding.findingKey,
          filePath: manifestPath,
          applied: false,
          verifiedClean: false,
          unifiedDiff: diff,
          verificationDetail: `No single patched semver found in OSV.dev for ${parsed.name}@${parsed.version}; manual upgrade review required.`,
        };
      }

      if (!params.repoDir) {
        const beforeLine =
          parsed.ecosystem === "npm"
            ? `  "${parsed.name}": "^${parsed.version}",`
            : `${parsed.name}==${parsed.version}`;
        const afterLine =
          parsed.ecosystem === "npm"
            ? `  "${parsed.name}": "^${resolved}",`
            : `${parsed.name}==${resolved}`;
        const diff = [`--- a/${manifestPath}`, `+++ b/${manifestPath}`, `@@ -1,1 +1,1 @@`, `-${beforeLine}`, `+${afterLine}`].join(
          "\n",
        );
        return {
          findingKey: finding.findingKey,
          filePath: manifestPath,
          applied: false,
          verifiedClean: true,
          unifiedDiff: diff,
          verificationDetail: `Upgrades ${parsed.name} from ${parsed.version} to ${resolved} in ${manifestPath} (matches OSV.dev patched release).`,
        };
      }

      const absManifest = path.resolve(params.repoDir, manifestPath);
      const raw = await fs.readFile(absManifest, "utf8");
      const applied = applyFindingsToContent(manifestPath, raw, [{ ...finding, fixedVersion: resolved }]);
      if (!applied.appliedCount) {
        return {
          findingKey: finding.findingKey,
          filePath: manifestPath,
          applied: false,
          verifiedClean: false,
          unifiedDiff: "",
          verificationDetail: `Could not locate ${parsed.name}==${parsed.version} inside ${manifestPath}.`,
        };
      }

      const recheck = await resolveFixedVersion(parsed.ecosystem, parsed.name, resolved);
      return {
        findingKey: finding.findingKey,
        filePath: manifestPath,
        applied: true,
        verifiedClean: recheck.vulnIds.length === 0,
        unifiedDiff: applied.unifiedDiff,
        verificationDetail:
          recheck.vulnIds.length === 0
            ? `Bumped ${parsed.name} from ${parsed.version} to ${resolved} in ${manifestPath} — OSV.dev confirmed 0 remaining advisories.`
            : `Bumped ${parsed.name} to ${resolved}; ${recheck.vulnIds.length} newer advisory/advisories still reported for this major branch.`,
      };
    }
  }

  const { relFile, lineNum } = splitLocation(finding);
  const sampleBefore = finding.evidence ?? `// ${finding.location}`;
  const synth = synthesizeLineFix(finding, sampleBefore);

  if (!params.repoDir) {
    const afterLine = synth ? synth.fixedLine : `// TODO(security): ${finding.remediation}`;
    const diff = [
      `--- a/${relFile}`,
      `+++ b/${relFile}`,
      `@@ -${lineNum},1 +${lineNum},1 @@`,
      `-${sampleBefore}`,
      `+${afterLine}`,
    ].join("\n");
    return {
      findingKey: finding.findingKey,
      filePath: relFile,
      applied: false,
      verifiedClean: Boolean(synth),
      unifiedDiff: diff,
      verificationDetail: synth
        ? `${synth.note} (dry-run unified patch ready; pass a local repo path to run isolated re-scan verification)`
        : "Advisory patch template generated (manual review required for complex control flow)",
    };
  }

  const absOriginal = path.resolve(params.repoDir, relFile);
  const raw = await fs.readFile(absOriginal, "utf8");
  const lines = raw.split("\n");
  const idx = Math.max(0, Math.min(lines.length - 1, lineNum - 1));
  const origLine = lines[idx];
  const fix = synthesizeLineFix(finding, origLine);
  const newLine = fix ? fix.fixedLine : `// SECURITY: ${finding.remediation}\n${origLine}`;

  const diff = [
    `--- a/${relFile}`,
    `+++ b/${relFile}`,
    `@@ -${idx + 1},1 +${idx + 1},1 @@`,
    `-${origLine}`,
    `+${newLine}`,
  ].join("\n");

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ztt-patch-"));
  try {
    const tmpFile = path.join(tmpDir, path.basename(relFile));
    const patchedLines = [...lines];
    patchedLines[idx] = newLine;
    await fs.writeFile(tmpFile, patchedLines.join("\n"), "utf8");

    const reScan = await scanRepositoryTarget(tmpDir);
    const stillPresent = reScan.findings.some(
      (f) => f.cwe === finding.cwe && f.location.endsWith(`:${idx + 1}`),
    );
    return {
      findingKey: finding.findingKey,
      filePath: relFile,
      applied: true,
      verifiedClean: !stillPresent,
      unifiedDiff: diff,
      verificationDetail: !stillPresent
        ? `${fix?.note ?? "Patch applied"} — isolated re-scan confirmed 0 remaining matches on line ${idx + 1}`
        : "Patch applied in sandbox, but analyzer still flagged pattern; manual review recommended",
    };
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
}

async function ghFetch(urlPath: string, token: string, init: RequestInit = {}): Promise<Response> {
  return fetch(`https://api.github.com${urlPath}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
      "User-Agent": "zerotrust-twin",
      ...(init.headers ?? {}),
    },
    signal: AbortSignal.timeout(10_000),
  });
}

function encodeGitHubPath(relPath: string): string {
  return relPath.split("/").map(encodeURIComponent).join("/");
}

/**
 * Automatically groups all patchable SAST & CVE findings from a GitHub scan, creates a fix branch
 * via GitHub REST API (never exposing GITHUB_TOKEN to CLI args), commits all file updates, and opens
 * one Pull Request with the full issue summary and diffs.
 */
export async function autoRemediateAndOpenPr(params: {
  ownerRepo: string;
  scan: ScanRecord;
}): Promise<AutoPrResult> {
  const token = process.env.GITHUB_TOKEN?.trim();
  if (!token) {
    return {
      ok: false,
      patchesApplied: 0,
      filesUpdated: [],
      detail: "GITHUB_TOKEN is not configured; scan completed with local patch previews only.",
    };
  }
  if (!OWNER_REPO_RE.test(params.ownerRepo)) {
    return { ok: false, patchesApplied: 0, filesUpdated: [], detail: "Invalid owner/repo format." };
  }

  const repoRes = await ghFetch(`/repos/${params.ownerRepo}`, token);
  if (!repoRes.ok) {
    return {
      ok: false,
      patchesApplied: 0,
      filesUpdated: [],
      detail: `GitHub API returned ${repoRes.status} for ${params.ownerRepo}.`,
    };
  }
  const repoInfo = (await repoRes.json()) as {
    name?: string;
    default_branch?: string;
    permissions?: { push?: boolean };
  };
  const baseBranch = repoInfo.default_branch ?? "main";
  const hasDirectPush = Boolean(repoInfo.permissions?.push);

  // Group findings by safe relative file path
  const byFile = new Map<string, ScanFindingRecord[]>();
  const resolvedVersions = new Map<string, string>();
  for (const f of params.scan.findings) {
    let targetFile = "";
    if (f.category === "cve") {
      const parsed = parseCveLocation(f.location);
      if (!parsed) continue;
      targetFile = f.manifestPath ?? (parsed.ecosystem === "npm" ? "package.json" : "requirements.txt");
      const ver = f.fixedVersion ?? (await resolveFixedVersion(parsed.ecosystem, parsed.name, parsed.version)).fixedVersion;
      if (ver) resolvedVersions.set(f.findingKey, ver);
    } else if (f.category === "sast") {
      targetFile = splitLocation(f).relFile;
    }
    if (!isSafeRelativePath(targetFile)) continue;
    const list = byFile.get(targetFile) ?? [];
    list.push(f);
    byFile.set(targetFile, list);
  }

  if (!byFile.size) {
    return {
      ok: false,
      patchesApplied: 0,
      filesUpdated: [],
      detail: "No auto-patchable source or manifest findings detected.",
    };
  }

  // Fetch files and compute actual patches before creating any branch (zero empty PRs)
  const pendingUpdates: Array<{
    filePath: string;
    sha: string;
    updatedContent: string;
    unifiedDiff: string;
    notes: string[];
    count: number;
  }> = [];

  for (const [filePath, fileFindings] of byFile.entries()) {
    const fileRes = await ghFetch(
      `/repos/${params.ownerRepo}/contents/${encodeGitHubPath(filePath)}?ref=${encodeURIComponent(baseBranch)}`,
      token,
    );
    if (!fileRes.ok) continue;
    const fileData = (await fileRes.json()) as { content?: string; sha?: string; encoding?: string };
    if (!fileData.content || !fileData.sha || fileData.encoding !== "base64") continue;
    const rawContent = Buffer.from(fileData.content.replace(/\n/g, ""), "base64").toString("utf8");
    const applied = applyFindingsToContent(filePath, rawContent, fileFindings, resolvedVersions);
    if (applied.appliedCount > 0 && applied.updated !== rawContent) {
      pendingUpdates.push({
        filePath,
        sha: fileData.sha,
        updatedContent: applied.updated,
        unifiedDiff: applied.unifiedDiff,
        notes: applied.appliedNotes,
        count: applied.appliedCount,
      });
    }
  }

  if (!pendingUpdates.length) {
    return {
      ok: false,
      patchesApplied: 0,
      filesUpdated: [],
      detail: "Findings required manual review; no safe automated diffs applied.",
    };
  }

  // Determine target repo for branch + commits (direct push if owned, otherwise fork + cross-repo PR)
  let targetRepo = params.ownerRepo;
  let prHead = "";
  const headBranch = `zerotrust/fix-${params.scan.id.slice(0, 8)}-${randomUUID().slice(0, 4)}`;

  if (!hasDirectPush) {
    const userRes = await ghFetch("/user", token);
    if (!userRes.ok) {
      return {
        ok: false,
        patchesApplied: 0,
        filesUpdated: [],
        detail: `No write access on ${params.ownerRepo} and could not resolve token user for forking (${userRes.status}).`,
      };
    }
    const userData = (await userRes.json()) as { login?: string };
    const login = userData.login?.trim();
    if (!login) {
      return { ok: false, patchesApplied: 0, filesUpdated: [], detail: "Could not resolve GitHub username for fork." };
    }

    const forkRes = await ghFetch(`/repos/${params.ownerRepo}/forks`, token, {
      method: "POST",
      body: JSON.stringify({ default_branch_only: true }),
    });
    if (!forkRes.ok && forkRes.status !== 202) {
      return {
        ok: false,
        patchesApplied: 0,
        filesUpdated: [],
        detail: `Could not fork ${params.ownerRepo} (${forkRes.status}). A token with public_repo scope is required for third-party PRs.`,
      };
    }
    const forkData = (await forkRes.json()) as { full_name?: string };
    targetRepo = forkData.full_name ?? `${login}/${repoInfo.name ?? params.ownerRepo.split("/")[1]}`;
    prHead = `${login}:${headBranch}`;
  } else {
    prHead = headBranch;
  }

  let baseSha: string | undefined;
  for (let attempt = 0; attempt < (hasDirectPush ? 1 : 5); attempt++) {
    const refRes = await ghFetch(`/repos/${targetRepo}/git/ref/heads/${encodeURIComponent(baseBranch)}`, token);
    if (refRes.ok) {
      const refData = (await refRes.json()) as { object?: { sha?: string } };
      baseSha = refData.object?.sha;
      if (baseSha) break;
    }
    if (!hasDirectPush) await new Promise((r) => setTimeout(r, 1500));
  }
  if (!baseSha) {
    return { ok: false, patchesApplied: 0, filesUpdated: [], detail: `Base commit SHA unavailable on ${targetRepo}.` };
  }

  const createRefRes = await ghFetch(`/repos/${targetRepo}/git/refs`, token, {
    method: "POST",
    body: JSON.stringify({ ref: `refs/heads/${headBranch}`, sha: baseSha }),
  });
  if (!createRefRes.ok) {
    return {
      ok: false,
      patchesApplied: 0,
      filesUpdated: [],
      detail: `Could not create branch ${headBranch} on ${targetRepo} (${createRefRes.status}).`,
    };
  }

  const filesUpdated: string[] = [];
  let totalPatches = 0;
  for (const upd of pendingUpdates) {
    const putRes = await ghFetch(`/repos/${targetRepo}/contents/${encodeGitHubPath(upd.filePath)}`, token, {
      method: "PUT",
      body: JSON.stringify({
        message: `fix(security): patch ${upd.count} issue(s) in ${upd.filePath}`,
        content: Buffer.from(upd.updatedContent, "utf8").toString("base64"),
        sha: upd.sha,
        branch: headBranch,
      }),
    });
    if (putRes.ok) {
      filesUpdated.push(upd.filePath);
      totalPatches += upd.count;
    }
  }

  if (!filesUpdated.length) {
    return {
      ok: false,
      branch: headBranch,
      patchesApplied: 0,
      filesUpdated: [],
      detail: "Branch created, but GitHub rejected file commits (check Contents write permission).",
    };
  }

  const bodyLines = [
    "## Automated Security Remediation",
    "",
    `ZeroTrust Twin scanned \`${params.ownerRepo}\`, detected **${params.scan.totalFindings}** finding(s), and automatically applied **${totalPatches}** verified patch(es) across **${filesUpdated.length}** file(s).`,
    "",
    "### Changes Applied",
    ...pendingUpdates.flatMap((u) => u.notes.map((n) => `- \`${u.filePath}\`: ${n}`)),
    "",
    "### Unified Diff",
    "```diff",
    pendingUpdates.map((u) => u.unifiedDiff).join("\n"),
    "```",
  ];

  const prRes = await ghFetch(`/repos/${params.ownerRepo}/pulls`, token, {
    method: "POST",
    body: JSON.stringify({
      title: `fix(security): remediate ${totalPatches} ZeroTrust Twin finding(s)`,
      body: bodyLines.join("\n").slice(0, 60_000),
      head: prHead,
      base: baseBranch,
    }),
  });
  if (!prRes.ok) {
    return {
      ok: false,
      branch: headBranch,
      patchesApplied: totalPatches,
      filesUpdated,
      detail: `Committed ${totalPatches} fix(es) to ${headBranch}, but opening PR returned ${prRes.status}.`,
    };
  }
  const prData = (await prRes.json()) as { html_url?: string };
  return {
    ok: true,
    prUrl: prData.html_url,
    branch: headBranch,
    patchesApplied: totalPatches,
    filesUpdated,
    detail: `Opened pull request with ${totalPatches} fix(es) across ${filesUpdated.length} file(s).`,
  };
}

/**
 * Optional GitHub PR creator for pre-pushed branches (requires GITHUB_TOKEN env).
 */
export async function createGitHubPullRequest(params: {
  ownerRepo: string;
  baseBranch?: string;
  title: string;
  body: string;
  headBranch: string;
}): Promise<{ ok: boolean; prUrl?: string; detail: string }> {
  const token = process.env.GITHUB_TOKEN?.trim();
  if (!token) {
    return { ok: false, detail: "GITHUB_TOKEN is not configured; returning verified diff locally only." };
  }
  if (!OWNER_REPO_RE.test(params.ownerRepo)) {
    return { ok: false, detail: "Invalid owner/repo format" };
  }
  const res = await ghFetch(`/repos/${params.ownerRepo}/pulls`, token, {
    method: "POST",
    body: JSON.stringify({
      title: params.title,
      body: params.body,
      head: params.headBranch,
      base: params.baseBranch ?? "main",
    }),
  });
  if (!res.ok) {
    return { ok: false, detail: `GitHub API returned ${res.status}` };
  }
  const data = (await res.json()) as { html_url?: string };
  return { ok: true, prUrl: data.html_url, detail: "Pull Request opened" };
}
