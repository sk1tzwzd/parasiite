import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";

export const dynamic = "force-dynamic";

const schema = z.object({
  status: z.enum(["DRAFT", "PLANNED", "PUBLISHED", "REJECTED"]).optional(),
  targetUrl: z.string().url().max(2_000).nullable().optional(),
  placementUrl: z.string().url().max(2_000).nullable().optional(),
  notes: z.string().trim().max(2_000).nullable().optional(),
});

export async function PATCH(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid placement update." }, { status: 400 });
  }
  const { id } = await ctx.params;
  const existing = await prisma.seoPlacement.findFirst({ where: { id, creatorId: admin.userId } });
  if (!existing) return NextResponse.json({ error: "Placement not found." }, { status: 404 });
  const placement = await prisma.seoPlacement.update({
    where: { id: existing.id },
    data: {
      ...parsed.data,
      ...(parsed.data.status === "PUBLISHED" ? { publishedAt: existing.publishedAt ?? new Date() } : {}),
      ...(parsed.data.status && parsed.data.status !== "PUBLISHED" ? { publishedAt: null } : {}),
    },
  });
  return NextResponse.json({ ok: true, placement });
}

export async function DELETE(_req: Request, ctx: { params: Promise<{ id: string }> }) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const { id } = await ctx.params;
  const existing = await prisma.seoPlacement.findFirst({ where: { id, creatorId: admin.userId }, select: { id: true } });
  if (!existing) return NextResponse.json({ error: "Placement not found." }, { status: 404 });
  await prisma.seoPlacement.delete({ where: { id: existing.id } });
  return NextResponse.json({ ok: true });
}
