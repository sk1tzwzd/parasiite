import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { COMMAND_MAX, issueCampaignCommand } from "@/lib/campaigns/commands";
import { CampaignError } from "@/lib/campaigns/service";

export const maxDuration = 900;

const schema = z.object({ command: z.string().min(1).max(COMMAND_MAX) });

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "A single command of 1-200 printable characters is required." }, { status: 400 });
  try {
    const { id } = await params;
    const result = await issueCampaignCommand(user.userId, id, parsed.data.command);
    return NextResponse.json({ ok: true, ...result });
  } catch (error) {
    const status = error instanceof CampaignError ? error.status : isExecutionDenied(error) ? 403 : 409;
    return NextResponse.json({ error: error instanceof Error ? error.message : "Command failed." }, { status });
  }
}
