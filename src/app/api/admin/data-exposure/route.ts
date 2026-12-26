import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { scanDataExposure } from "@/lib/scanners/data-exposure";

const schema = z.object({
  urls: z.array(z.string().min(4).max(2000)).min(1).max(30),
  rateLimit: z.boolean().optional(),
});

export const maxDuration = 300;

/** Admin-only data-exposure scanner: backend secrets, open BaaS, config files, SQLi. */
export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) {
    return NextResponse.json({ error: "Provide 1-30 URLs (one per line)." }, { status: 400 });
  }
  try {
    const out = await scanDataExposure(parsed.data.urls, { rateLimit: parsed.data.rateLimit ?? false });
    return NextResponse.json(out);
  } catch (e) {
    return NextResponse.json({ error: e instanceof Error ? e.message : "Data-exposure scan failed." }, { status: 400 });
  }
}
