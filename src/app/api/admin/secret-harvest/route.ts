import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { harvestTargetSecrets } from "@/lib/campaigns/harvest";
import { prisma } from "@/lib/db";

export const maxDuration = 300;

const schema = z.object({ scanId: z.string().min(1).max(64) });

export async function GET(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const scanId = new URL(req.url).searchParams.get("scanId") || undefined;
  const secrets = await prisma.harvestedSecret.findMany({
    where: { userId: user.userId, ...(scanId ? { scanId } : {}) },
    orderBy: { createdAt: "desc" },
    take: 300,
    select: {
      id: true, scanId: true, sourceUrl: true, detectorId: true, provider: true, label: true, type: true,
      masked: true, validationStatus: true, validationDetail: true, chain: true,
      address: true, balance: true, balanceCheckedAt: true, createdAt: true,
    },
  });
  return NextResponse.json({ secrets }, { headers: { "Cache-Control": "no-store" } });
}

export async function POST(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "scanId is required." }, { status: 400 });
  try {
    return NextResponse.json(await harvestTargetSecrets(user.userId, parsed.data.scanId));
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Harvest failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
