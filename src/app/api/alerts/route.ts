import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";

export const dynamic = "force-dynamic";

function alertScope(userId: string) {
  return {
    OR: [{ userId }, { target: { userId } }],
  };
}

export async function GET(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const url = new URL(req.url);
  const unreadOnly = url.searchParams.get("unread") === "1";
  const scope = alertScope(user.userId);
  const where = unreadOnly ? { AND: [scope, { read: false }] } : scope;

  const [alerts, unreadCount] = await Promise.all([
    prisma.alert.findMany({
      where,
      orderBy: { createdAt: "desc" },
      take: 100,
      include: { target: { select: { name: true, type: true } } },
    }),
    prisma.alert.count({ where: { AND: [scope, { read: false }] } }),
  ]);
  return NextResponse.json({ alerts, unreadCount });
}

const patchSchema = z.object({
  id: z.string().optional(),
  markAllRead: z.boolean().optional(),
  read: z.boolean().optional(),
});

export async function PATCH(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const body = await req.json().catch(() => null);
  const parsed = patchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }
  const { id, markAllRead, read } = parsed.data;
  const scope = alertScope(user.userId);

  if (markAllRead) {
    await prisma.alert.updateMany({
      where: { AND: [scope, { read: false }] },
      data: { read: true },
    });
  } else if (id) {
    const owned = await prisma.alert.findFirst({
      where: { id, ...scope },
      select: { id: true },
    });
    if (!owned) {
      return NextResponse.json({ error: "Alert not found" }, { status: 404 });
    }
    await prisma.alert.update({ where: { id }, data: { read: read ?? true } });
  }
  const unreadCount = await prisma.alert.count({
    where: { AND: [scope, { read: false }] },
  });
  return NextResponse.json({ ok: true, unreadCount });
}
