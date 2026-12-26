import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { SCAN_TYPES } from "@/lib/types";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";

export async function GET() {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  // Separate queries instead of the nested `scans: { take: 1 }` relation (Prisma SQLite
  // query engine panic "no entry found for key" at current data volume).
  const [targets, latestScans, scanCounts] = await Promise.all([
    prisma.target.findMany({ where: { userId: user.userId }, orderBy: { createdAt: "desc" } }),
    prisma.scan.findMany({
      where: { target: { userId: user.userId } },
      orderBy: { createdAt: "desc" },
      select: { id: true, targetId: true, status: true, riskScore: true, createdAt: true },
    }),
    prisma.scan.groupBy({
      by: ["targetId"],
      where: { target: { userId: user.userId } },
      _count: { _all: true },
    }),
  ]);
  const latestByTarget = new Map<string, { id: string; status: string; riskScore: number; createdAt: Date }>();
  for (const s of latestScans) {
    if (!latestByTarget.has(s.targetId)) {
      latestByTarget.set(s.targetId, { id: s.id, status: s.status, riskScore: s.riskScore, createdAt: s.createdAt });
    }
  }
  const countByTarget = new Map<string, number>(scanCounts.map((c) => [c.targetId, c._count._all]));
  return NextResponse.json(
    targets.map((t) => {
      const latest = latestByTarget.get(t.id);
      return { ...t, scans: latest ? [latest] : [], _count: { scans: countByTarget.get(t.id) ?? 0 } };
    })
  );
}

const createSchema = z.object({
  name: z.string().min(1).max(120),
  type: z.enum(SCAN_TYPES),
  reference: z.string().max(2000).optional(),
});

export async function POST(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const body = await req.json().catch(() => null);
  const parsed = createSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request", details: parsed.error.flatten() }, { status: 400 });
  }
  const target = await prisma.target.create({
    data: { ...parsed.data, userId: user.userId },
  });
  return NextResponse.json(target, { status: 201 });
}
