import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";
import {
  generateSharePassword,
  generateShareToken,
  hashSharePassword,
  isShareActive,
  shareUrl,
} from "@/lib/share";

export const dynamic = "force-dynamic";

const postSchema = z.object({
  /** Days until the link expires. Default 30. Pass null for no expiry. */
  expiresInDays: z.number().int().min(1).max(365).nullable().optional(),
});

async function loadOwnedScan(userId: string, scanId: string) {
  return prisma.scan.findFirst({
    where: { id: scanId, target: { userId } },
    select: { id: true, status: true },
  });
}

/** GET current share status for a scan (does not return the plaintext password). */
export async function GET(_req: Request, ctx: { params: Promise<{ id: string }> }) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  const { id } = await ctx.params;

  const scan = await loadOwnedScan(user.userId, id);
  if (!scan) return NextResponse.json({ error: "Scan not found" }, { status: 404 });

  const share = await prisma.scanShare.findUnique({ where: { scanId: id } });
  if (!share || !isShareActive(share)) {
    return NextResponse.json({ active: false });
  }

  return NextResponse.json({
    active: true,
    url: shareUrl(share.token),
    token: share.token,
    expiresAt: share.expiresAt,
    createdAt: share.createdAt,
  });
}

/**
 * Create or regenerate a password-protected customer share link.
 * Always mint a fresh random password and return it once in the response.
 */
export async function POST(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  const { id } = await ctx.params;

  const scan = await loadOwnedScan(user.userId, id);
  if (!scan) return NextResponse.json({ error: "Scan not found" }, { status: 404 });
  if (scan.status !== "DONE") {
    return NextResponse.json({ error: "Only completed scans can be shared." }, { status: 400 });
  }

  const body = await req.json().catch(() => ({}));
  const parsed = postSchema.safeParse(body ?? {});
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  const password = generateSharePassword();
  const passwordHash = await hashSharePassword(password);
  const token = generateShareToken();
  const days = parsed.data.expiresInDays === undefined ? 30 : parsed.data.expiresInDays;
  const expiresAt = days == null ? null : new Date(Date.now() + days * 86_400_000);

  const share = await prisma.scanShare.upsert({
    where: { scanId: id },
    create: {
      scanId: id,
      token,
      passwordHash,
      expiresAt,
      revokedAt: null,
    },
    update: {
      token,
      passwordHash,
      expiresAt,
      revokedAt: null,
      createdAt: new Date(),
    },
  });

  return NextResponse.json({
    active: true,
    url: shareUrl(share.token),
    token: share.token,
    password, // shown once — operator must copy it for the customer
    expiresAt: share.expiresAt,
    createdAt: share.createdAt,
  });
}

/** Revoke the customer share link. */
export async function DELETE(_req: Request, ctx: { params: Promise<{ id: string }> }) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  const { id } = await ctx.params;

  const scan = await loadOwnedScan(user.userId, id);
  if (!scan) return NextResponse.json({ error: "Scan not found" }, { status: 404 });

  const existing = await prisma.scanShare.findUnique({ where: { scanId: id } });
  if (!existing) return NextResponse.json({ active: false });

  await prisma.scanShare.update({
    where: { scanId: id },
    data: { revokedAt: new Date() },
  });

  return NextResponse.json({ active: false });
}
