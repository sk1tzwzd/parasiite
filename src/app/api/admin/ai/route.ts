import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { getRun, latestItems, listRunItems, listRuns } from "@/lib/ai/store";
import { runTriageAgent } from "@/lib/ai/triage";
import { runLootAnalystAgent } from "@/lib/ai/lootalyst";
import { runExplorerAgent } from "@/lib/ai/explorer";
import { runReporterAgent } from "@/lib/ai/reporter";
import { CLAUDE_MODEL } from "@/lib/claude";

export const dynamic = "force-dynamic";
export const maxDuration = 300;

const AGENTS = [
  {
    id: "triage",
    name: "Triage agent",
    description:
      "Reviews recent scanner findings, labels each TRUE_POSITIVE / FALSE_POSITIVE / NEEDS_REVIEW with confidence, suggested severity and action. Already-triaged findings are skipped.",
  },
  {
    id: "lootalyst",
    name: "Loot analyst",
    description:
      "Classifies DARKWEB credential providers by host (counts + validation status only, never plaintext) into lead tiers A/B/C with a suggested next read-only action.",
  },
  {
    id: "explorer",
    name: "Explorer agent",
    description:
      "Logs in with an ACTIVE DARKWEB credential and crawls same-host pages read-only (GET only), mapping data pages, forms and endpoints, then summarises observed exposure.",
  },
  {
    id: "reporter",
    name: "Reporter agent",
    description:
      "Turns recent findings (with triage verdicts) into a concise, evidence-backed Markdown report draft.",
  },
] as const;

/**
 * GET /api/admin/ai                     → agents, recent runs, latest verdicts, model info
 * GET /api/admin/ai?runId=...           → run + its items
 */
export async function GET(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const url = new URL(req.url);
  const runId = url.searchParams.get("runId");
  if (runId) {
    const run = await getRun(runId, user.userId);
    if (!run) return NextResponse.json({ error: "Run not found." }, { status: 404 });
    return NextResponse.json({ run, items: await listRunItems(runId, 200) });
  }
  const configured = Boolean(process.env.ANTHROPIC_API_KEY && !process.env.ANTHROPIC_API_KEY.includes("REPLACE_ME"));
  return NextResponse.json({
    configured,
    model: CLAUDE_MODEL,
    agents: AGENTS,
    runs: await listRuns(user.userId, 20),
    recentFindings: await latestItems(user.userId, "FINDING", 40),
    recentLoot: await latestItems(user.userId, "LOOT", 40),
    recentExplorer: await latestItems(user.userId, "EXPLORER", 60),
    recentReports: await latestItems(user.userId, "REPORT", 10),
  });
}

const schema = z.object({
  action: z.literal("run"),
  agent: z.enum(["triage", "lootalyst", "explorer", "reporter"]),
  limit: z.number().int().min(1).max(30).optional(),
  sinceHours: z.number().int().min(1).max(720).optional(),
  maxPages: z.number().int().min(1).max(30).optional(),
  host: z.string().min(3).max(200).optional(),
  credentialId: z.string().min(3).max(80).optional(),
  target: z.string().min(2).max(200).optional(),
});

/**
 * POST /api/admin/ai { action: "run", agent: "triage" | "lootalyst" | "explorer" | "reporter", ... }
 *   triage:   limit?, sinceHours?
 *   lootalyst: limit?
 *   explorer: maxPages?, host?, credentialId?
 *   reporter: target?, limit?, sinceHours?
 */
export async function POST(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid request. Use { action: "run", agent: "triage" | "lootalyst" | "explorer" | "reporter", ... }.' }, { status: 400 });
  }
  try {
    const body = parsed.data;
    if (body.agent === "triage") {
      return NextResponse.json(await runTriageAgent(user.userId, { limit: body.limit, sinceHours: body.sinceHours }));
    }
    if (body.agent === "explorer") {
      return NextResponse.json(await runExplorerAgent(user.userId, { maxPages: body.maxPages, host: body.host, credentialId: body.credentialId }));
    }
    if (body.agent === "reporter") {
      return NextResponse.json(await runReporterAgent(user.userId, { target: body.target, limit: body.limit, sinceHours: body.sinceHours }));
    }
    return NextResponse.json(await runLootAnalystAgent(user.userId, { limit: body.limit }));
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "AI agent run failed." }, { status: 500 });
  }
}
