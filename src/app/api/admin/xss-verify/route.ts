import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { verifyReflectedXss } from "@/lib/xss/verify";

export const maxDuration = 120;

const schema = z.object({
  url: z.string().url().max(2000),
  param: z.string().max(64).regex(/^[A-Za-z0-9_-]+$/).optional(),
});

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Provide one http(s) URL." }, { status: 400 });
  const param = parsed.data.param ?? "q";
  try {
    const targetUrl = new URL(parsed.data.url);
    const target = await prisma.target.create({
      data: {
        userId: maybe.userId,
        name: `xss:${targetUrl.host}`.slice(0, 120),
        type: "WEBSITE",
        reference: targetUrl.toString(),
        scanConfig: JSON.stringify({ type: "WEBSITE", url: targetUrl.toString(), authorized: true }),
      },
      select: { id: true },
    });
    const scan = await prisma.scan.create({
      data: { targetId: target.id, status: "DONE", type: "WEBSITE", summary: "reflected XSS verification", riskScore: 0 },
      select: { id: true },
    });
    const result = await verifyReflectedXss({ url: parsed.data.url, param, userId: maybe.userId, scanId: scan.id });
    await prisma.scan.update({
      where: { id: scan.id },
      data: {
        summary: result.executed
          ? `Reflected XSS executes on ${targetUrl.host} [${param}]`
          : `XSS not proven on ${targetUrl.host} [${param}]`,
        riskScore: result.executed ? 75 : 0,
      },
    });
    return NextResponse.json({ scanId: scan.id, ...result });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "XSS verification failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
