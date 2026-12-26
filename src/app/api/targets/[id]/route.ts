import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";

async function ownedTarget(userId: string, id: string) {
  return prisma.target.findFirst({ where: { id, userId } });
}

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const { id } = await params;
  const target = await prisma.target.findFirst({
    where: { id, userId: user.userId },
    include: { scans: { orderBy: { createdAt: "desc" } } },
  });
  if (!target) return NextResponse.json({ error: "Target not found" }, { status: 404 });
  return NextResponse.json(target);
}

const patchSchema = z.object({
  /** Include this target when the user clicks "Check for new alerts". */
  monitoringEnabled: z.boolean().optional(),
});

export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const { id } = await params;
  const existing = await ownedTarget(user.userId, id);
  if (!existing) return NextResponse.json({ error: "Target not found" }, { status: 404 });

  const body = await req.json().catch(() => null);
  const parsed = patchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }
  const target = await prisma.target.update({ where: { id }, data: parsed.data });
  return NextResponse.json(target);
}

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const { id } = await params;
  const existing = await ownedTarget(user.userId, id);
  if (!existing) return NextResponse.json({ error: "Target not found" }, { status: 404 });

  await prisma.target.delete({ where: { id } }).catch(() => null);
  return NextResponse.json({ ok: true });
}
