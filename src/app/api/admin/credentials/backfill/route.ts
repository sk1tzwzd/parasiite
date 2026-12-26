import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { backfillCredentials } from "@/lib/loot/credentials";
import { isExecutionDenied } from "@/lib/campaigns/access-control";

export const maxDuration = 120;

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const body = await req.json().catch(() => ({}));
  const limit = Math.min(Math.max(Number((body as { limit?: unknown }).limit ?? 500) || 500, 1), 2_000);
  try {
    return NextResponse.json(await backfillCredentials(maybe.userId, limit));
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Backfill failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
