/**
 * Triage agent — LLM review of recent scanner findings.
 *
 * Noise filter + prioritization: each untriaged Finding gets a verdict
 * (TRUE_POSITIVE / FALSE_POSITIVE / NEEDS_REVIEW), a confidence score, a
 * suggested severity and an action. It never edits findings; it records the
 * verdict in AiRunItem (kind=FINDING, refId=findingId). Findings already
 * triaged by an earlier run are skipped.
 */
import { z } from "zod";
import { prisma } from "../db";
import { callJsonModel } from "./llm";
import { addItems, createRun, existingRefIds, finishRun } from "./store";

const verdictSchema = z.object({
  verdicts: z.array(
    z.object({
      id: z.string(),
      verdict: z.enum(["TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_REVIEW"]),
      confidence: z.coerce.number().min(0).max(100),
      suggested_severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "NONE"]).optional(),
      suggested_action: z.enum(["dismiss", "keep", "escalate", "investigate"]).optional(),
      reason: z.string().max(600),
    })
  ),
});

export type TriageItem = {
  findingId: string;
  title: string;
  target: string;
  originalSeverity: string;
  verdict: "TRUE_POSITIVE" | "FALSE_POSITIVE" | "NEEDS_REVIEW";
  confidence: number;
  suggestedSeverity: string;
  suggestedAction: string;
  reason: string;
};

export type TriageResult = {
  runId: string | null;
  agent: "triage";
  checked: number;
  counts: { TRUE_POSITIVE: number; FALSE_POSITIVE: number; NEEDS_REVIEW: number };
  items: TriageItem[];
  tokensIn: number;
  tokensOut: number;
  message?: string;
};

const SYSTEM_PROMPT = `You are PARASIITE's triage agent. PARASIITE's deterministic scanners (HTTP probes, Nuclei, header checks, DNS/SMTP checks, hunt engine) produce Findings. You review each Finding's evidence and decide whether it is a real, evidence-supported security issue or scanner noise.

Verdicts:
- TRUE_POSITIVE: the evidence supports a real vulnerability/exposure (e.g. SQLi confirmed by error or timing, unsanitized reflected XSS, exposed credentials/data, unauthenticated admin panel, open database with data).
- FALSE_POSITIVE: noise, workflow notes, boilerplate aggregated hygiene issues, scanner artifacts or claims the evidence does not support.
- NEEDS_REVIEW: evidence is ambiguous/truncated and a human should look.

Common PARASIITE noise that is FALSE_POSITIVE (not a real vulnerability): "Nuclei scan did not complete cleanly", "Contact / disclosure channels discovered", "Possible AI/LLM feature detected (not confirmed)", "Prototype-style parameter marker reflected" / "Reflected input marker observed but HTML encoding prevented XSS in probe", "Cloudflare bot challenge limited application-layer testing", "SMTP VRFY user enumeration returned generic acceptance", "Security hygiene: N boilerplate issue(s) collapsed" (unless it states a concrete exploitable issue), "Cleartext HTTP accessible homepage" when it is just the standard redirect, "Mixed Content Resources Loaded on HTTPS Page" (real but low), service-signature checks that only match a redirect/404 page (e.g. MinIO health endpoint answering on a Cloudflare redirect page).
Time-based SQL injection findings are only TRUE_POSITIVE when the evidence shows a controlled timing difference or database error; generic latency differences without a control are usually FALSE_POSITIVE.

For every input finding return: id, verdict, confidence (0-100), suggested_severity (CRITICAL|HIGH|MEDIUM|LOW|INFO|NONE), suggested_action (dismiss|keep|escalate|investigate), reason (one concise English sentence, max 300 chars).

Respond with ONE JSON object: {"verdicts":[{"id":"<finding id>","verdict":"TRUE_POSITIVE|FALSE_POSITIVE|NEEDS_REVIEW","confidence":0-100,"suggested_severity":"...","suggested_action":"...","reason":"..."}]}. Include one entry for every id in the input.`;

function truncate(text: string, max: number): string {
  const clean = text.replace(/\s+/g, " ").trim();
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

export async function runTriageAgent(
  userId: string,
  opts: { limit?: number; sinceHours?: number } = {}
): Promise<TriageResult> {
  const limit = Math.min(Math.max(Math.floor(opts.limit ?? 12), 1), 30);
  const sinceHours = Math.min(Math.max(Math.floor(opts.sinceHours ?? 72), 1), 720);
  const since = new Date(Date.now() - sinceHours * 3_600_000);

  const findings = await prisma.finding.findMany({
    where: { createdAt: { gte: since }, scan: { target: { userId } } },
    orderBy: { createdAt: "desc" },
    take: 400,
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

  const already = await existingRefIds(userId, "FINDING");
  const candidates = findings.filter((f) => !already.has(f.id)).slice(0, limit);
  if (!candidates.length) {
    return {
      runId: null,
      agent: "triage",
      checked: 0,
      counts: { TRUE_POSITIVE: 0, FALSE_POSITIVE: 0, NEEDS_REVIEW: 0 },
      items: [],
      tokensIn: 0,
      tokensOut: 0,
      message: `No untriaged findings in the last ${sinceHours}h.`,
    };
  }

  const runId = await createRun(userId, "triage", `findings=${candidates.length} sinceHours=${sinceHours}`);
  try {
    const payload = candidates.map((f) => ({
      id: f.id,
      target: f.scan?.target?.name ?? "unknown",
      scanType: f.scan?.type ?? "unknown",
      title: f.title,
      severity: f.severity,
      category: f.category,
      description: truncate(f.description ?? "", 500),
      evidence: truncate(f.evidence ?? "", 1200),
    }));

    const result = await callJsonModel({
      system: SYSTEM_PROMPT,
      user: `Findings to triage (${payload.length} items, JSON array):\n${JSON.stringify(payload)}\n\nReturn the JSON object with a verdict for every id.`,
      maxTokens: 3600,
      parse: (raw) => verdictSchema.parse(raw),
    });

    const byId = new Map(candidates.map((f) => [f.id, f]));
    const counts = { TRUE_POSITIVE: 0, FALSE_POSITIVE: 0, NEEDS_REVIEW: 0 };
    const items: TriageItem[] = [];
    for (const v of result.data.verdicts) {
      const finding = byId.get(v.id);
      if (!finding) continue;
      counts[v.verdict]++;
      items.push({
        findingId: finding.id,
        title: finding.title,
        target: finding.scan?.target?.name ?? "unknown",
        originalSeverity: finding.severity,
        verdict: v.verdict,
        confidence: Math.round(v.confidence),
        suggestedSeverity: v.suggested_severity ?? "INFO",
        suggestedAction: v.suggested_action ?? "investigate",
        reason: truncate(v.reason, 300),
      });
    }

    await addItems(
      runId,
      userId,
      "FINDING",
      items.map((item) => ({
        refId: item.findingId,
        label: item.title,
        verdict: item.verdict,
        confidence: item.confidence,
        reason: item.reason,
        action: `${item.suggestedAction} (${item.suggestedSeverity})`,
      }))
    );
    await finishRun(runId, {
      status: "DONE",
      outputJson: JSON.stringify({ counts, checked: items.length }),
      tokensIn: result.inputTokens,
      tokensOut: result.outputTokens,
      itemsCount: items.length,
    });

    return {
      runId,
      agent: "triage",
      checked: items.length,
      counts,
      items,
      tokensIn: result.inputTokens,
      tokensOut: result.outputTokens,
    };
  } catch (error) {
    await finishRun(runId, { status: "ERROR", error: error instanceof Error ? error.message : "triage agent failed" });
    throw error;
  }
}
