import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { getCrackJobDetail } from "@/lib/cracking/service";

export const dynamic = "force-dynamic";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const { id } = await params;
  try {
    return NextResponse.json({ job: await getCrackJobDetail(maybe.userId, id) });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Crack job not found." }, { status: 404 });
  }
}
