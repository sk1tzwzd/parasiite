import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { createDistributionPack } from "@/lib/seo/distribution";

export const dynamic = "force-dynamic";

const schema = z.object({
  articleId: z.string().min(1).max(64),
  platform: z.string().trim().min(2).max(80),
});

export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid pack." }, { status: 400 });
  }
  try {
    const result = await createDistributionPack(admin.userId, parsed.data.articleId, parsed.data.platform);
    return NextResponse.json({ ok: true, ...result }, { status: 201 });
  } catch (error) {
    return NextResponse.json({ error: (error as Error).message }, { status: 400 });
  }
}
