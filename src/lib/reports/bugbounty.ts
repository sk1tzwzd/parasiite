/**
 * Bug bounty / disclosure report generation.
 *
 * Turns an exploit-grade Finding or a successful ExploitRun into a
 * structured report ready to submit to a bug bounty program or send to
 * the site owner: title, severity, class, repro steps, impact,
 * remediation, evidence.
 */
import { prisma } from "@/lib/db";

/** Minimal shapes we accept (Prisma model rows). */
interface FindingLike {
  id: string;
  scanId: string;
  title: string;
  severity: string;
  category: string;
  description: string;
  evidence?: string | null;
  remediation?: string | null;
  references?: string | null;
}

interface ExploitRunLike {
  id: string;
  findingId: string;
  scanId: string;
  userId: string;
  kind: string;
  status: string;
  success: boolean;
  /** DETECTED | VALIDATED | DATA_ACCESSED | CODE_EXECUTED | PERSISTED */
  outcome?: string;
  sideEffects?: string | null;
  target: string;
  evidence?: string | null;
}

/** Evidence-backed phrase for a run's outcome, safe to put in a disclosure. */
function proofPhrase(run: ExploitRunLike): string {
  switch (run.outcome) {
    case "PERSISTED":
      return "the vulnerability was actively exploited and retained access was planted";
    case "CODE_EXECUTED":
      return "the vulnerability was actively exploited and code execution was proven";
    case "DATA_ACCESSED":
      return "the vulnerability was actively exploited and sensitive data was read";
    case "VALIDATED":
      return "the vulnerability was confirmed to be reachable, without crossing a data or code boundary";
    default:
      return "exploitation was attempted but not proven";
  }
}

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

export function severityRank(sev: string): number {
  return SEVERITY_ORDER[sev?.toUpperCase()] ?? 0;
}

/** Human-readable vulnerability class from a finding / exploit kind. */
export function vulnClassFor(input: { category?: string; kind?: string; title?: string }): string {
  const hay = `${input.category ?? ""} ${input.kind ?? ""} ${input.title ?? ""}`.toLowerCase();
  if (hay.includes("sql injection") || hay.includes("sqli")) return "SQL Injection (CWE-89)";
  if (hay.includes("xss") || hay.includes("cross-site scripting")) return "Cross-Site Scripting (CWE-79)";
  if (hay.includes("subdomain takeover")) return "Subdomain Takeover (CWE-350)";
  if (hay.includes("log4shell") || hay.includes("log4j")) return "Log4Shell RCE (CWE-502)";
  if (hay.includes("shellshock")) return "Shellshock RCE (CWE-78)";
  if (hay.includes("heartbleed")) return "Heartbleed Info Disclosure (CWE-125)";
  if (hay.includes("ssrf")) return "Server-Side Request Forgery (CWE-918)";
  if (hay.includes("prompt injection") || hay.includes("llm")) return "LLM Prompt Injection (CWE-1427)";
  if (hay.includes("gpt4free") || hay.includes("g4f_exec") || hay.includes("mcppy") || hay.includes("mcp_py_exec") || hay.includes("mcp-python-interpreter"))
    return "Unauthenticated AI/MCP Service RCE (CWE-306)";
  if (hay.includes("apache roller") || hay.includes("roller_ognl") || hay.includes("cve-2026-134176"))
    return "Expression Language Injection RCE (CWE-917)";
  if (hay.includes("webmin") || hay.includes("webmin_pam_rce") || hay.includes("cve-2026-156569"))
    return "Authentication Bypass to RCE (CWE-287)";
  if (hay.includes("daptin") || hay.includes("daptin_olric_cache") || hay.includes("cve-2026-156554"))
    return "Exposed Internal Cache Service (CWE-1188)";
  if (hay.includes("runpod") || hay.includes("ai service")) return "Exposed AI Infrastructure (CWE-284)";
  if (hay.includes("dbtakeover") || /\b(mongo|mysql|postgres|mssql|elasticsearch|memcached)\b/.test(hay))
    return "Exposed Database Service (CWE-284)";
  if (hay.includes("adminpanel") || hay.includes("wordpress") || hay.includes("phpmyadmin"))
    return "Weak Admin Credentials (CWE-521)";
  if (hay.includes("ftp")) return "Anonymous FTP Access (CWE-284)";
  if (hay.includes("rdp")) return "Exposed RDP Service (CWE-284)";
  if (hay.includes("leaked") || hay.includes("secret")) return "Leaked Secrets / Credentials (CWE-798)";
  return input.category || "Unclassified Vulnerability";
}

export interface ReportDraft {
  userId: string;
  findingId?: string | null;
  exploitRunId?: string | null;
  scanId?: string | null;
  title: string;
  severity: string;
  vulnClass: string;
  target: string;
  asset?: string | null;
  description: string;
  reproSteps: string;
  impact: string;
  remediation: string;
  evidence?: string | null;
  references?: string | null;
}

/** Build a report draft from a Finding (optionally enriched by an ExploitRun). */
export function draftFromFinding(
  userId: string,
  finding: FindingLike,
  targetName: string,
  run?: ExploitRunLike | null,
): ReportDraft {
  const sev = finding.severity?.toUpperCase();
  const severity = sev === "CRITICAL" || sev === "HIGH" ? sev : sev === "MEDIUM" ? "MEDIUM" : "LOW";
  const vulnClass = vulnClassFor({ category: finding.category, kind: run?.kind, title: finding.title });
  const proven = run?.success
    ? `\n\nExploit proof (${run.kind}): ${proofPhrase(run)} — see evidence below.`
    : "";
  return {
    userId,
    findingId: finding.id,
    exploitRunId: run?.id ?? null,
    scanId: finding.scanId,
    title: `${vulnClass.split(" (")[0]} on ${targetName}: ${finding.title}`,
    severity,
    vulnClass,
    target: targetName,
    asset: targetName,
    description: `${finding.description}${proven}`,
    reproSteps: [
      `1. Navigate to ${targetName} (authorized scope).`,
      `2. Locate the affected functionality per the finding: ${finding.title}.`,
      run
        ? `3. Execute the ${run.kind} exploit against ${run.target} as PARASIITE did automatically.`
        : `3. Reproduce using the finding evidence below.`,
      `4. Observe the impact described in this report.`,
    ].join("\n"),
    impact:
      severity === "CRITICAL"
        ? "Full compromise of the affected asset is possible: attackers can execute code, extract sensitive data, or take over the service."
        : severity === "HIGH"
          ? "Attackers can abuse this issue to access sensitive data or gain unauthorized access to the affected system."
          : "Attackers can leverage this issue to degrade security posture or reach adjacent weaknesses.",
    remediation: finding.remediation ?? "Patch the affected component and validate the fix with a re-scan.",
    evidence: run?.evidence ?? finding.evidence ?? null,
    references: finding.references ?? null,
  };
}

/** Build a report draft from a successful ExploitRun alone. */
export function draftFromRun(userId: string, run: ExploitRunLike, targetName: string): ReportDraft {
  const vulnClass = vulnClassFor({ kind: run.kind });
  return {
    userId,
    findingId: run.findingId,
    exploitRunId: run.id,
    scanId: run.scanId,
    title: `${vulnClass.split(" (")[0]} on ${targetName} (${run.kind})`,
    severity: run.success ? "HIGH" : "MEDIUM",
    vulnClass,
    target: targetName,
    asset: targetName,
    description: `Active exploitation of ${run.kind} against ${run.target}: ${proofPhrase(run)}.`.trim(),
    reproSteps: `1. Run the ${run.kind} exploit against ${run.target}.\n2. Confirm the evidence below shows the reported outcome.`,
    impact: run.success
      ? "Direct proof of exploitation captured by an automated scanner; the issue is confirmed exploitable."
      : "The weakness was confirmed reachable during an authorized test; exploitation is not yet proven.",
    remediation: "Patch the affected component and validate the fix with a re-scan.",
    evidence: run.evidence ?? null,
    references: null,
  };
}

/** Persist a draft (idempotent: one report per finding). */
export async function saveReport(draft: ReportDraft): Promise<string | null> {
  if (draft.findingId) {
    const existing = await prisma.bugBountyReport.findFirst({
      where: { userId: draft.userId, findingId: draft.findingId },
      select: { id: true, status: true },
    });
    if (existing) {
      // A later confirmed exploit replaces a weaker draft for the same finding.
      if (existing.status === "DRAFT" && draft.exploitRunId) {
        await prisma.bugBountyReport.update({
          where: { id: existing.id },
          data: {
            exploitRunId: draft.exploitRunId,
            title: draft.title,
            severity: draft.severity,
            vulnClass: draft.vulnClass,
            description: draft.description,
            reproSteps: draft.reproSteps,
            impact: draft.impact,
            remediation: draft.remediation,
            evidence: draft.evidence ?? null,
          },
        });
      }
      return null;
    }
  }
  const row = await prisma.bugBountyReport.create({
    data: {
      userId: draft.userId,
      findingId: draft.findingId ?? null,
      exploitRunId: draft.exploitRunId ?? null,
      scanId: draft.scanId ?? null,
      title: draft.title,
      severity: draft.severity,
      vulnClass: draft.vulnClass,
      target: draft.target,
      asset: draft.asset ?? null,
      description: draft.description,
      reproSteps: draft.reproSteps,
      impact: draft.impact,
      remediation: draft.remediation,
      evidence: draft.evidence ?? null,
      references: draft.references ?? null,
    },
    select: { id: true },
  });
  return row.id;
}

/**
 * Auto-generate reports for every exploit-grade finding of a scan.
 * Returns the number of drafts created.
 */
export async function generateReportsForScan(
  userId: string,
  scanId: string,
  opts?: { minSeverity?: string },
): Promise<number> {
  const min = severityRank(opts?.minSeverity ?? "HIGH");
  const scan = await prisma.scan.findUnique({
    where: { id: scanId },
    select: {
      id: true,
      target: { select: { name: true } },
      findings: {
        select: {
          id: true,
          scanId: true,
          title: true,
          severity: true,
          category: true,
          description: true,
          evidence: true,
          remediation: true,
          references: true,
        },
      },
      exploitRuns: { select: { id: true, findingId: true, scanId: true, userId: true, kind: true, status: true, success: true, outcome: true, sideEffects: true, target: true, evidence: true } },
    },
  });
  if (!scan) return 0;
  const targetName = scan.target?.name ?? "target";
  let created = 0;
  for (const f of scan.findings) {
    if (severityRank(f.severity) < min) continue;
    // Synthetic exploit rows are the audit trail. The draft is the original finding.
    // Titles are prefixed by the exploit runner; keep both the current and legacy
    // wordings so an old row cannot produce a duplicate report.
    if (f.title.startsWith("Exploit verified") || f.title.startsWith("Exploit armed")) continue;
    if (f.title.toLowerCase().includes("attempt (unconfirmed)")) continue;
    const run = scan.exploitRuns.find((r) => r.findingId === f.id && r.success) ?? null;
    if (!run) continue;
    const draft = draftFromFinding(userId, f, targetName, run);
    const id = await saveReport(draft);
    if (id) created++;
  }
  return created;
}

/** Render a report as submission-ready Markdown. */
export function renderMarkdown(r: {
  title: string;
  severity: string;
  vulnClass: string;
  target: string;
  asset?: string | null;
  description: string;
  reproSteps: string;
  impact: string;
  remediation: string;
  evidence?: string | null;
  references?: string | null;
}): string {
  const lines = [
    `# ${r.title}`,
    "",
    `**Severity:** ${r.severity}`,
    `**Vulnerability class:** ${r.vulnClass}`,
    `**Target:** ${r.target}`,
    r.asset ? `**Asset:** ${r.asset}` : null,
    "",
    "## Description",
    r.description,
    "",
    "## Steps to reproduce",
    r.reproSteps,
    "",
    "## Impact",
    r.impact,
    "",
    "## Remediation",
    r.remediation,
  ].filter((l): l is string => l !== null);
  if (r.evidence) {
    lines.push("", "## Evidence", "```", r.evidence.slice(0, 8000), "```");
  }
  if (r.references) {
    let refs: string[] = [];
    try {
      refs = JSON.parse(r.references);
    } catch {
      refs = [r.references];
    }
    if (refs.length) lines.push("", "## References", ...refs.map((x) => `- ${x}`));
  }
  return lines.join("\n");
}
