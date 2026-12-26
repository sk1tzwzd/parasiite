import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { getHarvestedSecret } from "@/lib/campaigns/harvest";
import { prisma } from "@/lib/db";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  try {
    const { id } = await params;
    const secret = await getHarvestedSecret(user.userId, id, new URL(req.url).searchParams.get("reveal") === "1");
    return NextResponse.json({ secret }, { headers: { "Cache-Control": "no-store" } });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Secret not found." },
      { status: isExecutionDenied(error) ? 403 : 404 },
    );
  }
}

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const { id } = await params;
  const row = await prisma.harvestedSecret.findFirst({ where: { id, userId: user.userId }, select: { id: true } });
  if (!row) return NextResponse.json({ error: "Secret not found." }, { status: 404 });
  await prisma.harvestedSecret.delete({ where: { id } });
  return NextResponse.json({ ok: true });
}
