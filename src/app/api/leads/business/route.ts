import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { canUseLeads, isAuthUser, requireUserApi } from "@/lib/auth/guards";

export const dynamic = "force-dynamic";

const createSchema = z.object({
  source: z.enum(["INBOUND", "SCAN", "MANUAL", "JOBS"]).default("MANUAL"),
  status: z.enum(["NEW", "CONTACTED", "QUALIFIED", "WON", "LOST"]).optional(),
  name: z.string().max(160).optional().nullable(),
  email: z.string().email().max(200).optional().nullable().or(z.literal("")),
  phone: z.string().max(40).optional().nullable(),
  company: z.string().max(160).optional().nullable(),
  website: z.string().max(500).optional().nullable(),
  notes: z.string().max(4000).optional().nullable(),
  scanId: z.string().max(64).optional().nullable(),
  targetId: z.string().max(64).optional().nullable(),
});

export async function GET(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  if (!canUseLeads(user)) {
    return NextResponse.json({ error: "Leads CRM requires the PARASIITE Agency plan." }, { status: 403 });
  }

  const url = new URL(req.url);
  const status = url.searchParams.get("status");
  const source = url.searchParams.get("source");
  const q = (url.searchParams.get("q") || "").trim();
  const where: { userId: string; status?: string; source?: string } = { userId: user.userId };
  if (status && status !== "ALL") where.status = status;
  if (source && source !== "ALL") where.source = source;

  let leads = await prisma.businessLead.findMany({
    where,
    orderBy: { createdAt: "desc" },
    take: 500,
  });

  if (q) {
    const needle = q.toLowerCase();
    leads = leads.filter((l) => {
      const hay = `${l.company || ""} ${l.website || ""} ${l.notes || ""} ${l.name || ""} ${l.email || ""} ${l.source}`.toLowerCase();
      return hay.includes(needle);
    });
  }

  const counts = await prisma.businessLead.groupBy({
    by: ["status"],
    where: { userId: user.userId },
    _count: true,
  });

  const sourceCounts = await prisma.businessLead.groupBy({
    by: ["source"],
    where: { userId: user.userId },
    _count: true,
  });

  return NextResponse.json({
    leads,
    counts: Object.fromEntries(counts.map((c) => [c.status, c._count])),
    sourceCounts: Object.fromEntries(sourceCounts.map((c) => [c.source, c._count])),
  });
}

export async function POST(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  if (!canUseLeads(user)) {
    return NextResponse.json({ error: "Leads CRM requires the PARASIITE Agency plan." }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = createSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid lead data" }, { status: 400 });
  }

  const data = parsed.data;
  const email = data.email?.trim() ? data.email.trim().toLowerCase() : null;

  // Dedupe: same user + website or email already exists
  if (data.website || email) {
    const existing = await prisma.businessLead.findFirst({
      where: {
        userId: user.userId,
        OR: [
          ...(data.website ? [{ website: data.website }] : []),
          ...(email ? [{ email }] : []),
        ],
      },
    });
    if (existing) {
      const updated = await prisma.businessLead.update({
        where: { id: existing.id },
        data: {
          name: data.name || existing.name,
          email: email || existing.email,
          phone: data.phone || existing.phone,
          company: data.company || existing.company,
          website: data.website || existing.website,
          notes: data.notes || existing.notes,
          scanId: data.scanId || existing.scanId,
          targetId: data.targetId || existing.targetId,
        },
      });
      return NextResponse.json({ lead: updated, deduped: true });
    }
  }

  const lead = await prisma.businessLead.create({
    data: {
      userId: user.userId,
      source: data.source,
      status: data.status || "NEW",
      name: data.name || null,
      email,
      phone: data.phone || null,
      company: data.company || null,
      website: data.website || null,
      notes: data.notes || null,
      scanId: data.scanId || null,
      targetId: data.targetId || null,
    },
  });

  return NextResponse.json({ lead }, { status: 201 });
}
