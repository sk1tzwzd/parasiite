import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import {
  SHARE_COOKIE,
  checkSharePassword,
  isShareActive,
  shareCookieOptions,
  signShareView,
} from "@/lib/share";

export const dynamic = "force-dynamic";

const schema = z.object({
  password: z.string().min(4).max(128),
});

/** Unlock a password-protected scan share — sets a short-lived httpOnly view cookie. */
export async function POST(req: Request, ctx: { params: Promise<{ token: string }> }) {
  const { token } = await ctx.params;
  const body = await req.json().catch(() => null);
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Password required" }, { status: 400 });
  }

  const share = await prisma.scanShare.findUnique({
    where: { token },
    include: { scan: { select: { id: true, status: true } } },
  });

  if (!share || !isShareActive(share) || share.scan.status !== "DONE") {
    return NextResponse.json({ error: "This share link is invalid or has expired." }, { status: 404 });
  }

  const ok = await checkSharePassword(parsed.data.password.trim(), share.passwordHash);
  if (!ok) {
    return NextResponse.json({ error: "Incorrect password." }, { status: 401 });
  }

  const jwt = await signShareView(share.id, share.token);
  const res = NextResponse.json({ ok: true });
  const opts = shareCookieOptions(jwt);
  res.cookies.set(opts.name, opts.value, {
    httpOnly: opts.httpOnly,
    sameSite: opts.sameSite,
    secure: opts.secure,
    path: opts.path,
    maxAge: opts.maxAge,
  });
  // Clear any stale cookie name collision — cookie stores latest unlocked share token in JWT
  void SHARE_COOKIE;
  return res;
}
