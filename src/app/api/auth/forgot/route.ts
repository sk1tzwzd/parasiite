import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { clientIp, rateLimit } from "@/lib/rate-limit";
import { sendPasswordResetEmail, signPasswordResetToken } from "@/lib/auth/provision";

export const dynamic = "force-dynamic";

const schema = z.object({
  email: z.string().email().max(200),
});

export async function POST(req: Request) {
  const ip = clientIp(req);
  const hit = rateLimit(`forgot:${ip}`, 5, 60_000);
  if (!hit.ok) {
    return NextResponse.json(
      { error: "Too many requests. Try again shortly." },
      { status: 429, headers: { "Retry-After": String(hit.retryAfterSec) } }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = schema.safeParse(body);
  // Always return ok to avoid email enumeration
  if (!parsed.success) {
    return NextResponse.json({ ok: true });
  }

  const email = parsed.data.email.trim().toLowerCase();
  const user = await prisma.user.findUnique({
    where: { email },
    select: { id: true, email: true, status: true },
  });

  if (user && user.status === "ACTIVE") {
    try {
      const token = await signPasswordResetToken(user.id, user.email);
      await sendPasswordResetEmail({ email: user.email, token });
    } catch (e) {
      console.error("[forgot] failed", e);
    }
  }

  return NextResponse.json({
    ok: true,
    message: "If that email has an account, a reset link is on its way.",
  });
}
