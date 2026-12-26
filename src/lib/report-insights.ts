/**
 * Presentation-grade interpretation of a scan.
 *
 * This deliberately does not change stored severities or the legacy aggregate
 * score. Reports deduplicate findings, separate hardening from exploitable
 * vulnerabilities, exclude attempts from headline severity, and surface tool
 * coverage limits. A report must never turn "we tried" into "we compromised".
 */

export type ReportFinding = {
  id: string;
  title: string;
  severity: string;
  category: string;
  description: string;
  evidence: string | null;
  remediation: string | null;
  references: string | null;
};

export type ReportExploitRun = {
  id?: string;
  kind: string;
  status: string;
  success: boolean;
  outcome: string;
  sideEffects: string | null;
  target: string;
  evidence: string | null;
  storeSecrets: boolean;
  createdAt?: Date | string;
};

export type ClassifiedReportFinding = ReportFinding & {
  confidence: "OBSERVED" | "UNCONFIRMED";
  duplicateCount: number;
};

export type ClassifiedExploitRun = ReportExploitRun & {
  duplicateCount: number;
  recordedTarget: boolean;
  boundaryCrossed: boolean;
};

export type CoverageState = "COMPLETED" | "PARTIAL" | "FAILED";

const SEVERITY_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;

function severityRank(severity: string): number {
  const rank = SEVERITY_ORDER.indexOf(severity.toUpperCase() as (typeof SEVERITY_ORDER)[number]);
  return rank < 0 ? 0 : rank;
}

function normalizeText(value: string): string {
  return value.toLowerCase().replace(/\s+/g, " ").trim();
}

function firstUrl(value: string): string | null {
  const raw = value.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
  if (!raw) return null;
  try {
    const u = new URL(raw);
    u.hash = "";
    return u.toString().replace(/\/$/, "").toLowerCase();
  } catch {
    return null;
  }
}

function findingKey(f: ReportFinding): string {
  const target = firstUrl(`${f.evidence ?? ""}\n${f.description}`);
  // Without a URL, include the description so unrelated same-titled findings
  // are not silently collapsed.
  return [normalizeText(f.title), normalizeText(f.category), target ?? normalizeText(f.description).slice(0, 500)].join("|");
}

function isSyntheticExploitFinding(f: ReportFinding): boolean {
  return f.category === "Exploit" || /^Exploit (?:armed|verified)\b/i.test(f.title.trim());
}

function isCoverageFinding(f: ReportFinding): boolean {
  return f.category === "Scan Coverage" || /scan did not complete cleanly|coverage may be incomplete/i.test(f.title);
}

function isUnconfirmed(f: ReportFinding): boolean {
  const text = `${f.title}\n${f.description}`;
  return (
    !f.evidence?.trim() ||
    /\b(?:unconfirmed|not confirmed|attempt(?:ed)?|heuristic|requires? reproduction|could not be reproduced|not injectable|no injection (?:was )?confirmed|potential false positive)\b/i.test(
      text
    ) ||
    /(?:not exploited|no exploitation (?:was )?proven|payloads? (?:were |was )?encoded|encoded rather than executed|reflection only|no (?:victim )?callback|execution (?:was )?not proven)/i.test(
      text
    )
  );
}

function isHardening(f: ReportFinding): boolean {
  const text = `${f.category} ${f.title}`;
  return /\b(?:security headers?|content security policy|hsts|rate limit(?:ing)?|lockout|version disclosure|technology disclosure|fingerprint(?:ing)?|xmlrpc|wp-json|wordpress (?:rest|endpoint)|cookie|csrf|tls|certificate|cleartext http|mixed content|information disclosure|server header|x-powered-by|clickjacking|directory listing|http methods?|spf|dmarc|dns|caa|security\.txt)\b/i.test(
    text
  );
}

function dedupeFindings(findings: ReportFinding[]): ClassifiedReportFinding[] {
  const map = new Map<string, ClassifiedReportFinding>();
  for (const finding of findings) {
    const key = findingKey(finding);
    const current = map.get(key);
    if (current) {
      current.duplicateCount++;
      // Prefer the richest evidence/remediation from an identical finding.
      if ((finding.evidence?.length ?? 0) > (current.evidence?.length ?? 0)) current.evidence = finding.evidence;
      if (!current.remediation && finding.remediation) current.remediation = finding.remediation;
      continue;
    }
    map.set(key, {
      ...finding,
      confidence: isUnconfirmed(finding) ? "UNCONFIRMED" : "OBSERVED",
      duplicateCount: 1,
    });
  }
  return [...map.values()].sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
}

function recordedTarget(value: string): boolean {
  const target = value.trim();
  return !!target && !/^\((?:pending|unknown)\)$/i.test(target) && target !== "(not recorded)";
}

function dedupeRuns(runs: ReportExploitRun[]): ClassifiedExploitRun[] {
  const map = new Map<string, ClassifiedExploitRun>();
  for (const run of runs) {
    const target = recordedTarget(run.target) ? run.target.trim().toLowerCase() : "(not recorded)";
    const key = [run.kind, target, run.outcome, run.status].join("|");
    const current = map.get(key);
    if (current) {
      current.duplicateCount++;
      if ((run.evidence?.length ?? 0) > (current.evidence?.length ?? 0)) current.evidence = run.evidence;
      continue;
    }
    const boundaryCrossed =
      run.outcome === "DATA_ACCESSED" || run.outcome === "CODE_EXECUTED" || run.outcome === "PERSISTED";
    map.set(key, { ...run, target: recordedTarget(run.target) ? run.target : "", duplicateCount: 1, recordedTarget: recordedTarget(run.target), boundaryCrossed });
  }
  return [...map.values()];
}

function coverageFor(input: {
  status: string;
  summary: string | null;
  evidence: string | null;
  findings: ReportFinding[];
}): { state: CoverageState; label: string; notes: string[] } {
  const notes: string[] = [];
  if (input.status === "ERROR") {
    return { state: "FAILED", label: "Failed — no complete assessment", notes: ["The scan did not complete; its results are not a clean bill of health."] };
  }

  let partial = false;
  for (const f of input.findings.filter(isCoverageFinding)) {
    partial = true;
    const note = f.evidence?.trim() || f.description.trim();
    if (note) notes.push(note.slice(0, 1200));
  }
  const evidence = input.evidence ?? "";
  if (/nuclei[^\n]*(?:degraded|high request-failure|request errors)|coverage may be incomplete/i.test(evidence)) {
    partial = true;
  }
  if (/external tools skipped \([^\n]*challenge wall/i.test(evidence)) {
    partial = true;
    notes.push("Nuclei/SQLMap could not test through the target's challenge wall.");
  }
  if (/triage failed|analysis engine[^\n]*failed/i.test(input.summary ?? "")) {
    notes.push("AI triage was unavailable; deterministic scanner evidence is shown without model-generated remediation.");
  }

  return {
    state: partial ? "PARTIAL" : "COMPLETED",
    label: partial ? "Partial — tool errors or blocked checks" : "Scan completed",
    notes: [...new Set(notes)],
  };
}

export function buildReportModel(input: {
  status: string;
  summary: string | null;
  evidence?: string | null;
  findings: ReportFinding[];
  exploitRuns: ReportExploitRun[];
}) {
  const relevant = input.findings.filter((f) => f.category !== "Contact Information" && !isCoverageFinding(f));
  const syntheticExploitFindingsExcluded = relevant.filter(isSyntheticExploitFinding).length;
  const reportable = dedupeFindings(relevant.filter((f) => !isSyntheticExploitFinding(f)));
  const vulnerabilities = reportable.filter((f) => f.confidence === "OBSERVED" && !isHardening(f));
  const hardening = reportable.filter((f) => f.confidence === "OBSERVED" && isHardening(f));
  const needsReproduction = reportable.filter((f) => f.confidence === "UNCONFIRMED");
  const exploitRuns = dedupeRuns(input.exploitRuns);
  const confirmedRuns = exploitRuns.filter((r) => r.boundaryCrossed);
  const coverage = coverageFor({ ...input, evidence: input.evidence ?? null });

  const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of [...vulnerabilities, ...hardening]) {
    if (counts[f.severity] != null) counts[f.severity]++;
  }

  let headline = "No supported material findings";
  let headlineDetail = "No evidence-backed vulnerability or hardening finding was recorded. This does not establish that the target is secure.";
  if (confirmedRuns.length) {
    headline = "Exploitation confirmed";
    headlineDetail = `${confirmedRuns.length} unique exploit run(s) recorded data access, code execution, or persistence. See their evidence below.`;
  } else if (vulnerabilities.length) {
    const highest = [...vulnerabilities].sort((a, b) => severityRank(b.severity) - severityRank(a.severity))[0]!;
    const label = highest.severity.charAt(0) + highest.severity.slice(1).toLowerCase();
    headline = `${label} severity findings`;
    headlineDetail = `${vulnerabilities.length} unique evidence-backed vulnerability finding(s), separate from configuration and hardening observations.`;
  } else if (hardening.length) {
    headline = "Hardening gaps found";
    headlineDetail = `${hardening.length} unique configuration or hardening observation(s). These are posture issues, not proof of compromise.`;
  } else if (needsReproduction.length) {
    headline = "Reproduction required";
    headlineDetail = `${needsReproduction.length} check(s) remain unconfirmed and are excluded from headline severity.`;
  }

  return {
    headline,
    headlineDetail,
    counts,
    vulnerabilities,
    hardening,
    needsReproduction,
    exploitRuns,
    confirmedRuns,
    coverage,
    syntheticExploitFindingsExcluded,
    uniqueFindingCount: vulnerabilities.length + hardening.length,
  };
}

export type ScanReportModel = ReturnType<typeof buildReportModel>;
