import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { verifyPassword } from "@/lib/auth/password";
import { signSession, sessionCookieOptions } from "@/lib/auth/session";
import {
  checkLoginAllowed,
  clientIpFromRequest,
  recordLoginFailure,
  recordLoginSuccess,
} from "@/lib/auth/login-lockout";
import { isAccountExpired } from "@/lib/auth/guards";
import { looksLikeEmail, normalizeEmail, normalizeUsername } from "@/lib/auth/identity";

const schema = z.object({
  /** Username or email */
  email: z.string().min(2).max(200),
  password: z.string().min(1).max(200),
  invite: z.string().max(128).optional(),
});

export async function POST(req: Request) {
  const body = await req.json().catch(() => null);
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid username/email or password." }, { status: 400 });
  }

  const loginRaw = parsed.data.email.trim();
  const lockKey = loginRaw.toLowerCase();
  const ip = clientIpFromRequest(req);

  const allowed = checkLoginAllowed(lockKey, ip);
  if (!allowed.ok) {
    return NextResponse.json(
      { error: allowed.message, retryAfterSec: allowed.retryAfterSec },
      { status: 429, headers: { "Retry-After": String(allowed.retryAfterSec) } }
    );
  }

  let user = null;
  if (looksLikeEmail(loginRaw)) {
    user = await prisma.user.findUnique({ where: { email: normalizeEmail(loginRaw) } });
  } else {
    const username = normalizeUsername(loginRaw);
    if (username) {
      user = await prisma.user.findUnique({ where: { username } });
    }
  }

  if (!user || user.status !== "ACTIVE") {
    const locked = recordLoginFailure(lockKey, ip);
    if (!locked.ok) {
      return NextResponse.json(
        { error: locked.message, retryAfterSec: locked.retryAfterSec },
        { status: 429, headers: { "Retry-After": String(locked.retryAfterSec) } }
      );
    }
    return NextResponse.json({ error: "Invalid username/email or password." }, { status: 401 });
  }

  if (isAccountExpired(user.planExpiresAt) && user.role !== "ADMIN") {
    await prisma.user.update({ where: { id: user.id }, data: { status: "DISABLED" } }).catch(() => {});
    recordLoginFailure(lockKey, ip);
    return NextResponse.json(
      { error: "This vouch account has expired. Contact PARASIITE to renew access." },
      { status: 403 }
    );
  }

  const ok = await verifyPassword(parsed.data.password, user.passwordHash);
  if (!ok) {
    const locked = recordLoginFailure(lockKey, ip);
    if (!locked.ok) {
      return NextResponse.json(
        { error: locked.message, retryAfterSec: locked.retryAfterSec },
        { status: 429, headers: { "Retry-After": String(locked.retryAfterSec) } }
      );
    }
    return NextResponse.json({ error: "Invalid username/email or password." }, { status: 401 });
  }

  if (user.role !== "ADMIN" && user.role !== "USER") {
    return NextResponse.json({ error: "Invalid username/email or password." }, { status: 401 });
  }

  recordLoginSuccess(lockKey, ip);

  // Accept team invite on login when token matches this email
  if (parsed.data.invite) {
    const invite = await prisma.teamInvite.findUnique({
      where: { token: parsed.data.invite },
    });
    if (invite && !invite.acceptedAt && invite.email.toLowerCase() === user.email.toLowerCase()) {
      await prisma.$transaction([
        prisma.user.update({
          where: { id: user.id },
          data: { teamId: invite.teamId, plan: invite.plan || user.plan },
        }),
        prisma.teamInvite.update({
          where: { id: invite.id },
          data: { acceptedAt: new Date() },
        }),
      ]);
    }
  }

  const token = await signSession({
    userId: user.id,
    email: user.email,
    role: user.role as "ADMIN" | "USER",
  });

  const res = NextResponse.json({
    ok: true,
    user: {
      id: user.id,
      email: user.email,
      username: user.username,
      role: user.role,
      name: user.name,
    },
  });
  res.cookies.set(sessionCookieOptions(token));
  return res;
}
