import { NextResponse } from "next/server";
import { z } from "zod";
import { canUseLeads, isAuthUser, requireUserApi } from "@/lib/auth/guards";
import { ALL_JOB_BOARDS, generateLeads } from "@/lib/leads/generate";

export const dynamic = "force-dynamic";
export const maxDuration = 120;

const schema = z.object({
  query: z.string().max(120).optional(),
  boards: z
    .array(z.enum(["REMOTIVE", "REMOTEOK", "ARBEITNOW", "HN_HIRING", "THEMUSE", "JOBICY", "ADZUNA"]))
    .optional(),
  maxLeads: z.number().int().min(1).max(100).optional(),
  enrich: z.boolean().optional(),
});

export async function POST(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  if (!canUseLeads(user)) {
    return NextResponse.json({ error: "Lead generation requires the PARASIITE Agency plan." }, { status: 403 });
  }

  const body = await req.json().catch(() => ({}));
  const parsed = schema.safeParse(body ?? {});
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  try {
    const result = await generateLeads({
      userId: user.userId,
      query: parsed.data.query,
      boards: parsed.data.boards?.length ? parsed.data.boards : ALL_JOB_BOARDS,
      maxLeads: parsed.data.maxLeads,
      enrich: parsed.data.enrich,
    });
    return NextResponse.json(result);
  } catch (e) {
    console.error("[leads/generate] failed", e);
    return NextResponse.json({ error: "Lead generation failed. Try again." }, { status: 500 });
  }
}
