/**
 * Reporter agent — evidence-backed Markdown report drafts from Findings.
 *
 * Selects recent findings for a target (optionally), attaches any triage
 * verdicts, and asks the LLM for a concise client-facing report that only
 * cites the supplied evidence. The draft is stored in AiRun.outputJson and
 * summarised in a REPORT item; nothing is sent anywhere.
 */
import { z } from "zod";
import { prisma } from "../db";
import { callJsonModel } from "./llm";
import { addItems, createRun, finishRun } from "./store";

const reportSchema = z.object({
  title: z.string().max(160),
  executive_summary: z.string().max(1200),
  markdown: z.string().max(24_000),
});

export type ReporterResult = {
  runId: string | null;
  agent: "reporter";
  title?: string;
  executiveSummary?: string;
  markdown?: string;
  findingsUsed: number;
  tokensIn: number;
  tokensOut: number;
  message?: string;
};

const SYSTEM_PROMPT = `You are PARASIITE's reporter agent. Write a concise, client-facing, evidence-backed security report in Markdown from the findings provided.

Rules:
- Use ONLY the supplied findings and evidence. Do not invent CVEs, hosts, or data.
- Treat any finding whose triage verdict is FALSE_POSITIVE as noise: do not present it as a vulnerability (optionally mention the count under a short "Filtered noise" line).
- Order findings by real impact. For each finding include: title, severity, affected target, observed evidence (short quote), impact, and a concrete remediation.
- If triage suggested a different severity/action, say so when it differs from the original severity.
- If no real findings remain, say so plainly in the executive summary.
- Write in English, keep it crisp and professional, use Markdown headings and tables where useful.

Respond with ONE JSON object: {"title": string, "executive_summary": string, "markdown": string}. The markdown is the full report (title heading may be included).`;

function truncate(text: string, max: number): string {
  const clean = text.replace(/\s+/g, " ").trim();
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

export async function runReporterAgent(
  userId: string,
  opts: { target?: string; limit?: number; sinceHours?: number } = {}
): Promise<ReporterResult> {
  const limit = Math.min(Math.max(Math.floor(opts.limit ?? 8), 1), 20);
  const sinceHours = Math.min(Math.max(Math.floor(opts.sinceHours ?? 168), 1), 720);
  const since = new Date(Date.now() - sinceHours * 3_600_000);
  const target = opts.target?.trim() || undefined;

  const findings = await prisma.finding.findMany({
    where: {
      createdAt: { gte: since },
      scan: { target: { userId, ...(target ? { name: { contains: target } } : {}) } },
    },
    orderBy: { createdAt: "desc" },
    take: 80,
    include: {
      scan: {
        select: {
          type: true,
          riskScore: true,
          target: { select: { name: true, type: true } },
        },
      },
    },
  });

  type TriageRow = { refId: string; verdict: string; confidence: number; reason: string | null; action: string | null };
  const triageRows = await prisma.$queryRawUnsafe<TriageRow[]>(
    `SELECT "refId", "verdict", "confidence", "reason", "action" FROM "AiRunItem" WHERE "userId" = ? AND "kind" = 'FINDING' ORDER BY "createdAt" DESC LIMIT 2000`,
    userId
  );
  const triageMap = new Map<string, TriageRow>();
  for (const row of triageRows) if (!triageMap.has(row.refId)) triageMap.set(row.refId, row);

  const severityRank: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  const ranked = findings
    .filter((f) => {
      const t = triageMap.get(f.id);
      return !t || t.verdict !== "FALSE_POSITIVE" || f.severity === "CRITICAL" || f.severity === "HIGH";
    })
    .sort((a, b) => (severityRank[a.severity] ?? 9) - (severityRank[b.severity] ?? 9) || b.createdAt.getTime() - a.createdAt.getTime())
    .slice(0, limit);

  if (!ranked.length) {
    return {
      runId: null,
      agent: "reporter",
      findingsUsed: 0,
      tokensIn: 0,
      tokensOut: 0,
      message: target
        ? `No reportable findings for target containing "${target}" in the last ${sinceHours}h.`
        : `No reportable findings in the last ${sinceHours}h.`,
    };
  }

  const runId = await createRun(userId, "reporter", `target=${target ?? "any"} findings=${ranked.length} sinceHours=${sinceHours}`);
  try {
    const payload = ranked.map((f) => {
      const triage = triageMap.get(f.id);
      return {
        id: f.id,
        target: f.scan?.target?.name ?? "unknown",
        scanType: f.scan?.type ?? "unknown",
        title: f.title,
        severity: f.severity,
        category: f.category,
        description: truncate(f.description ?? "", 500),
        evidence: truncate(f.evidence ?? "", 1100),
        remediation: truncate(f.remediation ?? "", 300),
        triage: triage ? { verdict: triage.verdict, confidence: Number(triage.confidence ?? 0), reason: truncate(triage.reason ?? "", 240), action: triage.action ?? "" } : null,
      };
    });
    const llm = await callJsonModel({
      system: SYSTEM_PROMPT,
      user: `Findings for the report (${payload.length}, JSON array):\n${JSON.stringify(payload)}\n\nReturn the JSON object {title, executive_summary, markdown}.`,
      maxTokens: 4200,
      parse: (raw) => reportSchema.parse(raw),
    });
    const title = truncate(llm.data.title, 150);
    const executiveSummary = truncate(llm.data.executive_summary, 1100);
    const markdown = llm.data.markdown.slice(0, 24_000);

    await addItems(runId, userId, "REPORT", [
      {
        refId: target ?? "all",
        label: title,
        verdict: "DRAFT",
        confidence: 75,
        reason: executiveSummary.slice(0, 500),
        action: `Report draft — ${ranked.length} finding(s)`,
      },
    ]);
    await finishRun(runId, {
      status: "DONE",
      outputJson: JSON.stringify({ title, executive_summary: executiveSummary, markdown }).slice(0, 60_000),
      tokensIn: llm.inputTokens,
      tokensOut: llm.outputTokens,
      itemsCount: 1,
    });

    return {
      runId,
      agent: "reporter",
      title,
      executiveSummary,
      markdown,
      findingsUsed: ranked.length,
      tokensIn: llm.inputTokens,
      tokensOut: llm.outputTokens,
    };
  } catch (error) {
    await finishRun(runId, { status: "ERROR", error: error instanceof Error ? error.message : "reporter agent failed" });
    throw error;
  }
}
