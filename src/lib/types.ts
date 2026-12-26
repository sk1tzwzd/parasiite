import { z } from "zod";

export const SCAN_TYPES = ["CODE", "WEBSITE", "DEPENDENCY", "PASSWORD", "NETWORK", "AIINFRA", "LLM", "SECRETS", "STORAGE"] as const;
export type ScanType = (typeof SCAN_TYPES)[number];

export const PLANS = ["OPS", "AGENCY"] as const;
export type Plan = (typeof PLANS)[number];

export function normalizePlan(raw: string | null | undefined): Plan {
  return raw === "AGENCY" ? "AGENCY" : "OPS";
}

export function planLabel(plan: Plan): string {
  return plan === "AGENCY" ? "PARASIITE Agency" : "PARASIITE Ops";
}

/** Leads CRM + on-demand lead finder — Agency only. */
export function planHasLeads(plan: Plan): boolean {
  return plan === "AGENCY";
}

/** Map admin feature checkboxes → plan. */
export function planFromFeatures(features: { leads?: boolean }): Plan {
  return features.leads ? "AGENCY" : "OPS";
}

export const SCAN_STATUSES = ["PENDING", "RUNNING", "DONE", "ERROR"] as const;
export type ScanStatus = (typeof SCAN_STATUSES)[number];

export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
export type Severity = (typeof SEVERITIES)[number];

// Numeric weight per severity, used to compute an aggregate 0-100 risk score.
export const SEVERITY_WEIGHT: Record<Severity, number> = {
  CRITICAL: 40,
  HIGH: 25,
  MEDIUM: 12,
  LOW: 4,
  INFO: 1,
};

// A single finding as produced by the Claude analysis engine.
export const findingSchema = z.object({
  title: z.string().min(1).max(200),
  severity: z.enum(SEVERITIES),
  category: z.string().min(1).max(120),
  description: z.string().min(1).max(4000),
  evidence: z.string().max(4000).optional().nullable(),
  remediation: z.string().max(4000).optional().nullable(),
  references: z.array(z.string().max(500)).max(20).optional().default([]),
});
export type FindingInput = z.infer<typeof findingSchema>;

// The full structured response we expect back from Claude.
export const analysisSchema = z.object({
  summary: z.string().min(1).max(4000),
  riskScore: z.number().int().min(0).max(100).optional(),
  findings: z.array(findingSchema).max(200),
  /** Truncated scan telemetry for audit (crawl map, tool notes). */
  evidence: z.string().max(100_000).optional().nullable(),
});
export type AnalysisResult = z.infer<typeof analysisSchema>;

// Compute an aggregate 0-100 risk score from a list of findings when the
// model does not supply one (or to keep scoring consistent across scans).
export function computeRiskScore(findings: { severity: Severity }[]): number {
  if (findings.length === 0) return 0;
  const raw = findings.reduce((acc, f) => acc + (SEVERITY_WEIGHT[f.severity] ?? 0), 0);
  // Squash into 0-100 with diminishing returns so a single critical is high
  // but many lows don't runaway past 100.
  const score = 100 * (1 - Math.exp(-raw / 60));
  return Math.min(100, Math.round(score));
}

export function riskLabel(score: number): { label: string; tone: string } {
  if (score >= 75) return { label: "Critical", tone: "critical" };
  if (score >= 50) return { label: "High", tone: "high" };
  if (score >= 25) return { label: "Medium", tone: "medium" };
  if (score > 0) return { label: "Low", tone: "low" };
  return { label: "Clean", tone: "info" };
}
