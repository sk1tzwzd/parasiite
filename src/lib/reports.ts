import type { AnalysisResult } from "@/lib/types";
import { outcomeLabel } from "@/lib/exploits/types";
import { buildReportModel, type ClassifiedReportFinding } from "@/lib/report-insights";

/** Plain-English consequence line for an exploit outcome. */
function outcomeDetail(outcome: string): string {
  switch (outcome) {
    case "PERSISTED":
      return "The target was compromised and retained access was planted.";
    case "CODE_EXECUTED":
      return "The target was compromised — code execution was proven.";
    case "DATA_ACCESSED":
      return "The target was compromised — sensitive data was read.";
    case "VALIDATED":
      return "The weakness was confirmed, but no data or code boundary was crossed.";
    default:
      return "No exploitation was proven; the run is an attempt only.";
  }
}

export interface ExploitRunReport {
  kind: string;
  status: string;
  success: boolean;
  /** DETECTED | VALIDATED | DATA_ACCESSED | CODE_EXECUTED | PERSISTED */
  outcome: string;
  /** Operator-facing consequences (files written, sessions, lockouts). */
  sideEffects: string | null;
  target: string;
  evidence: string | null;
  storeSecrets: boolean;
  createdAt: Date | string;
}

export function scanToMarkdown(scan: {
  id: string;
  type: string;
  status: string;
  summary: string | null;
  evidence?: string | null;
  riskScore: number;
  createdAt: Date | string;
  target: { name: string; reference: string | null };
  findings: Array<{
    title: string;
    severity: string;
    category: string;
    description: string;
    evidence: string | null;
    remediation: string | null;
  }>;
  exploitRuns?: ExploitRunReport[];
}): string {
  const report = buildReportModel({
    status: scan.status,
    summary: scan.summary,
    evidence: scan.evidence ?? null,
    findings: scan.findings.map((f, index) => ({ ...f, id: `${scan.id}-finding-${index}`, references: null })),
    exploitRuns: scan.exploitRuns ?? [],
  });
  const lines: string[] = [
    `# PARASIITE Assessment Report`,
    "",
    `- **Target:** ${scan.target.name}`,
    ...(scan.target.reference ? [`- **Reference:** ${scan.target.reference}`] : []),
    `- **Type:** ${scan.type}`,
    `- **Status:** ${scan.status}`,
    `- **Coverage:** ${report.coverage.label}`,
    `- **Date:** ${new Date(scan.createdAt).toISOString()}`,
    `- **Scan ID:** ${scan.id}`,
    "",
    `## Assessment result`,
    "",
    `**${report.headline}.** ${report.headlineDetail}`,
    "",
    `Unique supported findings: ${report.uniqueFindingCount}. Unconfirmed and legacy synthetic attempt rows are excluded from this headline. No numeric aggregate is presented as proof of compromise.`,
    "",
  ];

  if (report.coverage.state !== "COMPLETED" || report.coverage.notes.length) {
    lines.push(`## Coverage limitations`, "", report.coverage.label, "");
    lines.push("Absence of findings in a degraded or blocked check is not evidence that the target is secure.", "");
    for (const note of report.coverage.notes) lines.push(`- ${note}`);
    lines.push("");
  }

  if (scan.summary) {
    lines.push(`## Scanner-generated summary`, "", scan.summary, "");
  }

  function pushFindings(title: string, findings: ClassifiedReportFinding[], note: string) {
    if (!findings.length) return;
    lines.push(`## ${title} (${findings.length})`, "", note, "");
    for (const f of findings) {
      lines.push(`### [${f.severity}] ${f.title}`, "");
      lines.push(
        `**Category:** ${f.category} · **Confidence:** ${f.confidence === "OBSERVED" ? "Observed evidence" : "Unconfirmed"}`
      );
      if (f.duplicateCount > 1) lines.push(`**Deduplication:** ${f.duplicateCount} identical rows merged`);
      lines.push("", f.description, "");
      if (f.evidence) {
        lines.push("**Evidence**", "", "```", f.evidence.slice(0, 4000), "```", "");
      }
      if (f.remediation) lines.push(`**Remediation:** ${f.remediation}`, "");
    }
  }

  pushFindings(
    "Evidence-backed vulnerabilities",
    report.vulnerabilities,
    "Distinct findings with recorded evidence. Severity is retained; no compromise is implied without a boundary-crossing exploit outcome."
  );
  pushFindings(
    "Security posture & hardening",
    report.hardening,
    "Configuration, exposure and defensive-control observations. These are not presented as CVEs or breaches."
  );
  pushFindings(
    "Needs reproduction — excluded from headline severity",
    report.needsReproduction,
    "Heuristic, incomplete or unconfirmed checks. These require independent reproduction."
  );

  if (report.exploitRuns.length) {
    lines.push(
      `## Exploit attempts & outcomes (${report.exploitRuns.length})`,
      "",
      "Only data access, code execution or persistence counts as a crossed security boundary. Validation and delivery alone do not prove compromise.",
      ""
    );
    for (const r of report.exploitRuns) {
      lines.push(`### [${r.outcome}] ${r.kind}`, "");
      lines.push(`- **Target:** ${r.recordedTarget ? r.target : "NOT RECORDED — insufficient for a High-severity claim"}`);
      if (r.createdAt) lines.push(`- **Date:** ${new Date(r.createdAt).toISOString()}`);
      lines.push(`- **Outcome:** ${outcomeLabel(r.outcome)}. ${outcomeDetail(r.outcome)}`);
      if (r.duplicateCount > 1) lines.push(`- **Deduplication:** ${r.duplicateCount} identical attempts merged`);
      if (r.sideEffects) lines.push(`- **Side effects:** ${r.sideEffects.replace(/\n/g, "; ")}`);
      lines.push("");
      if (r.evidence) {
        lines.push(`**Evidence**${r.storeSecrets ? " *(secrets unredacted)*" : ""}`, "", "```", r.evidence.slice(0, 4000), "```", "");
      }
    }
  }

  lines.push("---", `Generated by PARASIITE · Authorized testing only · Findings require independent reproduction before remediation decisions`);
  return lines.join("\n");
}

export function compareScans(
  a: { riskScore: number; findings: Array<{ title: string; severity: string }> },
  b: { riskScore: number; findings: Array<{ title: string; severity: string }> }
) {
  const key = (f: { title: string; severity: string }) =>
    `${f.severity}::${f.title.trim().toLowerCase()}`;
  const aKeys = new Set(a.findings.map(key));
  const bKeys = new Set(b.findings.map(key));
  const added = b.findings.filter((f) => !aKeys.has(key(f)));
  const removed = a.findings.filter((f) => !bKeys.has(key(f)));
  return {
    riskDelta: b.riskScore - a.riskScore,
    added,
    removed,
    unchanged: a.findings.filter((f) => bKeys.has(key(f))).length,
  };
}

export type { AnalysisResult };
