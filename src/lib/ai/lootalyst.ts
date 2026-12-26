/**
 * Loot analyst agent — LLM classification of DARKWEB credential providers.
 *
 * Groups the DARKWEB loot by provider host (counts, validation results, sample
 * URLs — no plaintext credentials leave the vault) and asks the model to
 * classify the target type and grade the lead (A/B/C) with a next action.
 * Providers already analysed by earlier runs are skipped.
 */
import { z } from "zod";
import { prisma } from "../db";
import { callJsonModel } from "./llm";
import { addItems, createRun, existingRefIds, finishRun } from "./store";

const verdictSchema = z.object({
  verdicts: z.array(
    z.object({
      provider: z.string(),
      category: z.string().max(60),
      lead_tier: z.enum(["A", "B", "C"]),
      next_action: z.string().max(240),
      reason: z.string().max(600),
    })
  ),
});

export type LootAnalystItem = {
  provider: string;
  category: string;
  leadTier: "A" | "B" | "C";
  nextAction: string;
  reason: string;
  total: number;
  active: number;
};

export type LootAnalystResult = {
  runId: string | null;
  agent: "lootalyst";
  checked: number;
  counts: { A: number; B: number; C: number };
  items: LootAnalystItem[];
  tokensIn: number;
  tokensOut: number;
  message?: string;
};

const SYSTEM_PROMPT = `You are PARASIITE's loot analyst agent. PARASIITE collects DARKWEB credentials (LeakRadar infostealer-log records) grouped by provider host. For each provider you receive: provider host, credential counts (total, active = login confirmed working, inactive = rejected, unknown = checked but inconclusive, pending = not checked yet, dead = checked and the domain no longer resolves), email-login count, and a sample URL.

Classify each provider into a short category (e.g. "clinic admin panel", "clinic CMS", "patient portal", "WordPress admin", "peptide shop account", "affiliate marketplace", "webmail", "ecommerce account", "unknown/dead").

Grade lead tier:
- A: administrative/staff/patient/customer data access is plausible (e.g. admin panel/CMS/webmail/WordPress admin, clinic portals), especially with ACTIVE or pending credentials — highest priority for read-only exploration.
- B: customer/affiliate/shop accounts (useful leads, lower data value), or unclear but alive hosts.
- C: low value, dead, or likely irrelevant. If every credential is dead (domain no longer resolves) or inactive, grade C and say so.
- Unknown credentials only mean the host answered but login could not be confirmed — still worth trying when the host resolves.

Suggest one concrete next read-only action (e.g. "log in and map admin routes", "try remaining pending credentials", "skip — dead domain").

Respond with ONE JSON object: {"verdicts":[{"provider":"<host>","category":"...","lead_tier":"A|B|C","next_action":"...","reason":"..."}]}. Include one entry for every provider in the input.`;

function truncate(text: string, max: number): string {
  const clean = text.replace(/\s+/g, " ").trim();
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

type ProviderRow = {
  provider: string;
  total: number;
  active: number;
  inactive: number;
  unknown: number;
  pending: number;
  dead: number;
  emailLogins: number;
  sampleUrl: string | null;
};

async function loadProviderStats(userId: string, limit: number): Promise<ProviderRow[]> {
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT "provider",
       COUNT(*) AS total,
       SUM(CASE WHEN "validationStatus" = 'ACTIVE' THEN 1 ELSE 0 END) AS active,
       SUM(CASE WHEN "validationStatus" = 'INACTIVE' THEN 1 ELSE 0 END) AS inactive,
       SUM(CASE WHEN "validationStatus" = 'UNKNOWN' THEN 1 ELSE 0 END) AS unknown,
       SUM(CASE WHEN "validationStatus" = 'UNVALIDATED' THEN 1 ELSE 0 END) AS pending,
       SUM(CASE WHEN "validationDetail" LIKE '%does not resolve%' THEN 1 ELSE 0 END) AS dead,
       SUM(CASE WHEN "login" LIKE '%@%' THEN 1 ELSE 0 END) AS emailLogins,
       MIN("sourceUrl") AS sampleUrl
     FROM "LootCredential"
     WHERE "userId" = ? AND "sourceKind" = 'DARKWEB'
     GROUP BY "provider"
     ORDER BY total DESC
     LIMIT ?`,
    userId,
    limit
  );
  return rows.map((row) => ({
    provider: String(row.provider ?? ""),
    total: Number(row.total ?? 0),
    active: Number(row.active ?? 0),
    inactive: Number(row.inactive ?? 0),
    unknown: Number(row.unknown ?? 0),
    pending: Number(row.pending ?? 0),
    dead: Number(row.dead ?? 0),
    emailLogins: Number(row.emailLogins ?? 0),
    sampleUrl: row.sampleUrl == null ? null : String(row.sampleUrl),
  }));
}

export async function runLootAnalystAgent(
  userId: string,
  opts: { limit?: number } = {}
): Promise<LootAnalystResult> {
  const limit = Math.min(Math.max(Math.floor(opts.limit ?? 15), 1), 30);
  const allProviders = await loadProviderStats(userId, 400);
  const already = await existingRefIds(userId, "LOOT");
  const candidates = allProviders.filter((p) => p.provider && !already.has(p.provider)).slice(0, limit);
  if (!candidates.length) {
    return {
      runId: null,
      agent: "lootalyst",
      checked: 0,
      counts: { A: 0, B: 0, C: 0 },
      items: [],
      tokensIn: 0,
      tokensOut: 0,
      message: "All DARKWEB providers have already been analysed.",
    };
  }

  const runId = await createRun(userId, "lootalyst", `providers=${candidates.length}`);
  try {
    const payload = candidates.map((p) => ({
      provider: p.provider,
      total: p.total,
      active: p.active,
      inactive: p.inactive,
      unknown: p.unknown,
      pending: p.pending,
      dead: p.dead,
      emailLogins: p.emailLogins,
      sampleUrl: truncate(p.sampleUrl ?? "", 140),
    }));

    const result = await callJsonModel({
      system: SYSTEM_PROMPT,
      user: `Providers to analyse (${payload.length} items, JSON array):\n${JSON.stringify(payload)}\n\nReturn the JSON object with one verdict for every provider.`,
      maxTokens: 3000,
      parse: (raw) => verdictSchema.parse(raw),
    });

    const byProvider = new Map(candidates.map((p) => [p.provider.toLowerCase(), p]));
    const counts = { A: 0, B: 0, C: 0 };
    const items: LootAnalystItem[] = [];
    for (const v of result.data.verdicts) {
      const stat = byProvider.get(v.provider.toLowerCase());
      if (!stat) continue;
      counts[v.lead_tier]++;
      items.push({
        provider: stat.provider,
        category: truncate(v.category, 60),
        leadTier: v.lead_tier,
        nextAction: truncate(v.next_action, 200),
        reason: truncate(v.reason, 300),
        total: stat.total,
        active: stat.active,
      });
    }
    items.sort((a, b) => a.leadTier.localeCompare(b.leadTier) || b.total - a.total);

    await addItems(
      runId,
      userId,
      "LOOT",
      items.map((item) => ({
        refId: item.provider,
        label: item.category,
        verdict: item.leadTier,
        confidence: item.leadTier === "A" ? 80 : item.leadTier === "B" ? 50 : 20,
        reason: item.reason,
        action: item.nextAction,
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
      agent: "lootalyst",
      checked: items.length,
      counts,
      items,
      tokensIn: result.inputTokens,
      tokensOut: result.outputTokens,
    };
  } catch (error) {
    await finishRun(runId, { status: "ERROR", error: error instanceof Error ? error.message : "loot analyst failed" });
    throw error;
  }
}
