import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { canUseLeads, isAuthUser, requireUserApi } from "@/lib/auth/guards";

export const dynamic = "force-dynamic";

const patchSchema = z.object({
  status: z.enum(["NEW", "CONTACTED", "QUALIFIED", "WON", "LOST"]).optional(),
  name: z.string().max(160).optional().nullable(),
  email: z.string().email().max(200).optional().nullable().or(z.literal("")),
  phone: z.string().max(40).optional().nullable(),
  company: z.string().max(160).optional().nullable(),
  website: z.string().max(500).optional().nullable(),
  notes: z.string().max(4000).optional().nullable(),
});

export async function PATCH(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  if (!canUseLeads(user)) {
    return NextResponse.json({ error: "Leads CRM requires the PARASIITE Agency plan." }, { status: 403 });
  }

  const { id } = await ctx.params;
  const existing = await prisma.businessLead.findFirst({ where: { id, userId: user.userId } });
  if (!existing) return NextResponse.json({ error: "Lead not found" }, { status: 404 });

  const body = await req.json().catch(() => null);
  const parsed = patchSchema.safeParse(body);
  if (!parsed.success) return NextResponse.json({ error: "Invalid update" }, { status: 400 });

  const data: Record<string, string | null> = {};
  if (parsed.data.status !== undefined) data.status = parsed.data.status;
  if (parsed.data.name !== undefined) data.name = parsed.data.name;
  if (parsed.data.email !== undefined) data.email = parsed.data.email?.trim() ? parsed.data.email.trim().toLowerCase() : null;
  if (parsed.data.phone !== undefined) data.phone = parsed.data.phone;
  if (parsed.data.company !== undefined) data.company = parsed.data.company;
  if (parsed.data.website !== undefined) data.website = parsed.data.website;
  if (parsed.data.notes !== undefined) data.notes = parsed.data.notes;

  const lead = await prisma.businessLead.update({ where: { id }, data });
  return NextResponse.json({ lead });
}

export async function DELETE(_req: Request, ctx: { params: Promise<{ id: string }> }) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  if (!canUseLeads(user)) {
    return NextResponse.json({ error: "Leads CRM requires the PARASIITE Agency plan." }, { status: 403 });
  }

  const { id } = await ctx.params;
  const existing = await prisma.businessLead.findFirst({ where: { id, userId: user.userId } });
  if (!existing) return NextResponse.json({ error: "Lead not found" }, { status: 404 });

  await prisma.businessLead.delete({ where: { id } });
  return NextResponse.json({ ok: true });
}
