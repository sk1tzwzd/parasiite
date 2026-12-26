import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { checkSecretBalance } from "@/lib/campaigns/harvest";

export const maxDuration = 60;

export async function POST(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  try {
    const { id } = await params;
    return NextResponse.json({ ok: true, balance: await checkSecretBalance(user.userId, id) }, {
      headers: { "Cache-Control": "no-store" },
    });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Balance check failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
