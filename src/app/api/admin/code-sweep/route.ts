import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { sweepCodeLeaks } from "@/lib/hunting/code-sweep";

export const dynamic = "force-dynamic";
export const maxDuration = 120;

const schema = z.object({
  keywords: z.string().min(1).max(80),
  urls: z.array(z.string().url().max(2000)).max(5).optional(),
});

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Provide a keyword (and optional URLs)." }, { status: 400 });
  try {
    return NextResponse.json(await sweepCodeLeaks(maybe.userId, parsed.data));
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Code-leak sweep failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
