import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { importKeywordMetrics } from "@/lib/seo/keywords";

export const dynamic = "force-dynamic";
export const maxDuration = 300;

const schema = z.object({
  csv: z.string().min(10).max(6_000_000),
  language: z.string().trim().min(2).max(12).default("en"),
  region: z.string().trim().min(2).max(40).default("GLOBAL"),
});

export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid CSV import." }, { status: 400 });
  }
  try {
    const result = await importKeywordMetrics(admin.userId, parsed.data.csv, {
      language: parsed.data.language,
      region: parsed.data.region,
    });
    return NextResponse.json({ ok: result.imported > 0, ...result }, { status: result.imported > 0 ? 200 : 400 });
  } catch (error) {
    return NextResponse.json({ error: (error as Error).message }, { status: 500 });
  }
}
