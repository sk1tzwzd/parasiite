import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { listXssHits } from "@/lib/xss/hits";

export const dynamic = "force-dynamic";

/** GET /api/admin/xss-hits — recent XSS collector beacons. */
export async function GET(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const limit = Number(new URL(req.url).searchParams.get("limit") ?? 200) || 200;
  try {
    return NextResponse.json({ hits: await listXssHits(limit) });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Could not load hits." }, { status: 500 });
  }
}
