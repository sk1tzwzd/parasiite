import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { backfillHashDetection } from "@/lib/cracking/service";

export const dynamic = "force-dynamic";

/** Idempotent scan of stored credentials for self-describing hash formats. */
export async function POST() {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  try {
    const result = await backfillHashDetection(maybe.userId);
    return NextResponse.json({ ok: true, ...result });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Hash detection failed." }, { status: 500 });
  }
}
