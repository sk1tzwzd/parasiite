import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { collectEditorialQuestions, refreshEditorialEvidence } from "@/lib/seo/automation";
import { generateArticleBatch } from "@/lib/seo/generator";
import { countGeneratedToday, publishNextReviewed } from "@/lib/seo/publish";
import { ensureSeoSchedule } from "@/lib/seo/schedule";

export const dynamic = "force-dynamic";
export const maxDuration = 300;

const inputSchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("collect") }),
  z.object({ action: z.literal("evidence"), question: z.string().trim().max(500).optional() }),
  z.object({
    action: z.literal("generate"),
    questionId: z.string().max(64).optional(),
    max: z.coerce.number().int().min(1).max(3).default(1),
  }),
  z.object({ action: z.literal("publish") }),
]);

export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = inputSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid action." }, { status: 400 });
  }
  try {
    if (parsed.data.action === "collect") {
      const result = await collectEditorialQuestions(admin.userId, { manual: true });
      return NextResponse.json({ ok: true, ...result });
    }
    if (parsed.data.action === "evidence") {
      const result = await refreshEditorialEvidence(admin.userId, parsed.data.question, 3);
      return NextResponse.json({ ok: true, ...result });
    }
    if (parsed.data.action === "publish") {
      const schedule = await ensureSeoSchedule(admin.userId);
      const result = await publishNextReviewed(admin.userId, {
        timezone: schedule.timezone,
        dailyCap: schedule.dailyPublishCap,
      });
      return NextResponse.json({ ok: true, published: result.published, errors: result.errors });
    }

    const schedule = await ensureSeoSchedule(admin.userId);
    const generatedToday = await countGeneratedToday(admin.userId, schedule.timezone);
    const remaining = Math.max(0, Math.min(schedule.dailyCandidateCap - generatedToday, parsed.data.max));
    if (remaining === 0) {
      return NextResponse.json({
        ok: true,
        generated: [],
        errors: [`Daily candidate cap reached (${generatedToday}/${schedule.dailyCandidateCap}).`],
      });
    }
    const result = await generateArticleBatch(admin.userId, {
      max: remaining,
      questionId: parsed.data.questionId,
    });
    return NextResponse.json({ ok: true, ...result });
  } catch (error) {
    const question = await prisma.seoQuestion.findFirst({
      where: { creatorId: admin.userId, status: "QUEUED" },
      orderBy: { score: "desc" },
      select: { text: true },
    }).catch(() => null);
    return NextResponse.json(
      {
        error: (error as Error).message || "Editorial action failed.",
        ...(question ? { nextCandidate: question.text } : {}),
      },
      { status: 503 }
    );
  }
}
