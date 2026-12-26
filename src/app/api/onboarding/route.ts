import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";

export const dynamic = "force-dynamic";

export async function POST(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  const body = await req.json().catch(() => ({}));
  await prisma.user.update({
    where: { id: user.userId },
    data: { onboardingDone: body?.done !== false },
  });
  return NextResponse.json({ ok: true });
}
