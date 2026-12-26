import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { validateNext } from "@/lib/loot/validate";

export const maxDuration = 120;

const schema = z.object({ limit: z.coerce.number().int().min(1).max(5).optional() });

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Invalid validation batch." }, { status: 400 });
  try {
    return NextResponse.json(await validateNext(maybe.userId, parsed.data.limit ?? 5));
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Validation batch failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
