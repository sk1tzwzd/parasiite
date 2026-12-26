import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { cancelCrackJobById } from "@/lib/cracking/service";

export async function POST(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const { id } = await params;
  try {
    await cancelCrackJobById(maybe.userId, id);
    return NextResponse.json({ ok: true, status: "CANCELLED" });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Cancel failed." }, { status: 409 });
  }
}
