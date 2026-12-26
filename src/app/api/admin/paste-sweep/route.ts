import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { sweepPastes } from "@/lib/campaigns/harvest";

export const maxDuration = 300;

const schema = z.object({
  keywords: z.string().max(100).optional(),
  budget: z.number().int().min(1).max(20).optional(),
  urls: z.array(z.string().url().max(2000)).max(10).optional(),
});

export async function POST(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Invalid paste sweep options." }, { status: 400 });
  try {
    return NextResponse.json(await sweepPastes(user.userId, parsed.data));
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Paste sweep failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
