import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { scrapeLeads } from "@/lib/scanners/lead-scraper";

const schema = z.object({
  urls: z.array(z.string().min(4).max(2000)).min(1).max(50),
  rateLimit: z.boolean().optional(),
});

export const maxDuration = 300;

/** Admin-only lead/contact scraper: public emails, lead forms, signup links. */
export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) {
    return NextResponse.json({ error: "Provide 1-50 URLs (one per line)." }, { status: 400 });
  }
  try {
    const out = await scrapeLeads(parsed.data.urls, { rateLimit: parsed.data.rateLimit ?? false });
    return NextResponse.json(out);
  } catch (e) {
    return NextResponse.json({ error: e instanceof Error ? e.message : "Lead scrape failed." }, { status: 400 });
  }
}
