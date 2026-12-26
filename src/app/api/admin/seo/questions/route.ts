import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { ingestQuestionInput } from "@/lib/seo/questions";

export const dynamic = "force-dynamic";

const schema = z.object({
  text: z.string().trim().min(12).max(500),
  language: z.string().trim().min(2).max(12).default("en"),
  region: z.string().trim().min(2).max(40).default("GLOBAL"),
  sourceUrl: z.string().url().max(2_000).refine((value) => /^https?:\/\//i.test(value), "Source URL must use http or https.").optional(),
});

export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid question." }, { status: 400 });
  }
  const result = await ingestQuestionInput(admin.userId, {
    ...parsed.data,
    sourceKind: "MANUAL",
    sourceTitle: "Manual research queue",
  });
  return NextResponse.json({ ok: result !== "skipped", result }, { status: result === "skipped" ? 400 : 201 });
}
