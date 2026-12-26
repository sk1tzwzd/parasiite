/** Bug bounty reports: list + generate from a scan. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { requireUserApi } from "@/lib/auth/guards";
import { generateReportsForScan } from "@/lib/reports/bugbounty";

function unauthorized(res: unknown): res is NextResponse {
  return res instanceof NextResponse;
}

export async function GET(req: NextRequest) {
  const maybe = await requireUserApi();
  if (unauthorized(maybe)) return maybe;
  const user = maybe;
  const url = new URL(req.url);
  const status = url.searchParams.get("status") ?? "";
  const take = Math.min(Number(url.searchParams.get("take") ?? 200) || 200, 1000);
  const reports = await prisma.bugBountyReport.findMany({
    where: {
      userId: user.userId,
      ...(status ? { status } : {}),
    },
    orderBy: { createdAt: "desc" },
    take,
    select: {
      id: true,
      title: true,
      severity: true,
      vulnClass: true,
      target: true,
      status: true,
      createdAt: true,
      reportedAt: true,
      findingId: true,
      exploitRunId: true,
    },
  });
  const counts = await prisma.bugBountyReport.groupBy({
    by: ["status"],
    where: { userId: user.userId },
    _count: { _all: true },
  });
  return NextResponse.json({ reports, counts });
}

export async function POST(req: NextRequest) {
  const maybe = await requireUserApi();
  if (unauthorized(maybe)) return maybe;
  const user = maybe;
  const body = await req.json().catch(() => null);
  if (!body?.scanId || typeof body.scanId !== "string") {
    return NextResponse.json({ error: "Provide a scanId." }, { status: 400 });
  }
  const scan = await prisma.scan.findFirst({
    where: { id: body.scanId, target: { userId: user.userId } },
    select: { id: true },
  });
  if (!scan) return NextResponse.json({ error: "Scan not found." }, { status: 404 });
  const created = await generateReportsForScan(user.userId, body.scanId, {
    minSeverity: body.minSeverity ?? "HIGH",
  });
  return NextResponse.json({ created });
}
