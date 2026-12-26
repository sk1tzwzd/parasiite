import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";
import { ensureScanWorkerForId } from "@/lib/scan-recovery";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const { id } = await params;

  // Re-kick orphaned background workers (deploy / dropped after()) and abandon
  // scans that have been RUNNING past the wall-clock. Polling the detail page
  // is enough to unstick a single scan without a full restart.
  await ensureScanWorkerForId(id).catch(() => "skip");

  const scan = await prisma.scan.findFirst({
    where: { id, target: { userId: user.userId } },
    include: {
      target: true,
      findings: { orderBy: { createdAt: "asc" } },
    },
  });
  if (!scan) {
    return NextResponse.json({ error: "Scan not found" }, { status: 404 });
  }
  return NextResponse.json(scan);
}

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const { id } = await params;
  const owned = await prisma.scan.findFirst({
    where: { id, target: { userId: user.userId } },
    select: { id: true },
  });
  if (!owned) {
    return NextResponse.json({ error: "Scan not found" }, { status: 404 });
  }
  await prisma.scan.delete({ where: { id } }).catch(() => null);
  return NextResponse.json({ ok: true });
}
