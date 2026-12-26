import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { verifyStoredXss } from "@/lib/xss/verify";

export const maxDuration = 120;

const schema = z.object({
  submitUrl: z.string().url().max(2000),
  viewUrl: z.string().url().max(2000),
  param: z.string().max(64).regex(/^[A-Za-z0-9_-]+$/).optional(),
});

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Provide submit and view URLs." }, { status: 400 });
  const submit = new URL(parsed.data.submitUrl);
  const view = new URL(parsed.data.viewUrl);
  try {
    const target = await prisma.target.create({
      data: {
        userId: maybe.userId,
        name: `xss-stored:${view.host}`.slice(0, 120),
        type: "WEBSITE",
        reference: view.toString(),
        scanConfig: JSON.stringify({ type: "WEBSITE", url: view.toString(), authorized: true }),
      },
      select: { id: true },
    });
    const scan = await prisma.scan.create({
      data: { targetId: target.id, status: "DONE", type: "WEBSITE", summary: "stored XSS verification", riskScore: 0 },
      select: { id: true },
    });
    const result = await verifyStoredXss({
      submitUrl: submit.toString(),
      viewUrl: view.toString(),
      param: parsed.data.param ?? "comment",
      userId: maybe.userId,
      scanId: scan.id,
    });
    await prisma.scan.update({
      where: { id: scan.id },
      data: {
        summary: result.executed ? `Stored XSS executes on ${view.host}` : `Stored XSS not proven on ${view.host}`,
        riskScore: result.executed ? 80 : 0,
      },
    });
    return NextResponse.json({ scanId: scan.id, ...result });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Stored XSS verification failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
