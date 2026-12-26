import { NextResponse } from "next/server";
import { rm } from "node:fs/promises";
import path from "node:path";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { dumpDirectory } from "@/lib/exploits/db-dump";

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const { id } = await params;
  const dump = await prisma.sqlDump.findFirst({ where: { id, userId: maybe.userId }, select: { id: true } });
  if (!dump) return NextResponse.json({ error: "Dump not found." }, { status: 404 });
  await rm(path.join(dumpDirectory(), id), { recursive: true, force: true }).catch(() => null);
  await prisma.sqlDump.delete({ where: { id } }).catch(() => null);
  return NextResponse.json({ ok: true });
}
