import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { approveQuestionForResearch, skipQuestion } from "@/lib/seo/questions";

export const dynamic = "force-dynamic";

const schema = z.object({ action: z.enum(["approve", "skip"]) });

export async function PATCH(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "Invalid action." }, { status: 400 });
  const { id } = await ctx.params;
  const ok = parsed.data.action === "approve"
    ? await approveQuestionForResearch(admin.userId, id)
    : await skipQuestion(admin.userId, id);
  return NextResponse.json({ ok }, { status: ok ? 200 : 404 });
}
