import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { CampaignError, cancelCampaign } from "@/lib/campaigns/service";

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  try {
    const { id } = await params;
    await cancelCampaign(user.userId, id);
    return NextResponse.json({ ok: true });
  } catch (error) {
    const status = error instanceof CampaignError ? error.status : isExecutionDenied(error) ? 403 : 500;
    return NextResponse.json({ error: error instanceof Error ? error.message : "Cancellation failed." }, { status });
  }
}
