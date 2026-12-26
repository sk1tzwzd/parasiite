import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";

const ACTIVE = ["DISCOVERING", "SCANNING", "EXPLOITING"] as const;

export async function POST(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const { id } = await params;
  const hunt = await prisma.vulnHunt.findFirst({
    where: { id, creatorId: admin.userId },
    select: { id: true, status: true, cancelRequested: true },
  });
  if (!hunt) return NextResponse.json({ error: "Hunt not found." }, { status: 404 });
  if (!ACTIVE.includes(hunt.status as (typeof ACTIVE)[number])) {
    return NextResponse.json({ error: `Hunt is already ${hunt.status}.` }, { status: 409 });
  }
  await prisma.vulnHunt.update({ where: { id: hunt.id }, data: { cancelRequested: true } });
  return NextResponse.json({ ok: true, message: "Cancellation will apply at the next safe boundary." });
}
