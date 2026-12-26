import { randomBytes } from "node:crypto";
import { SignJWT, jwtVerify } from "jose";
import { hashPassword, verifyPassword } from "@/lib/auth/password";
import { SITE_URL } from "@/lib/site";

export const SHARE_COOKIE = "parasiite_share";
const SHARE_VIEW_HOURS = 12;

function getSecret() {
  const secret = process.env.AUTH_SECRET;
  if (!secret || secret.length < 16) {
    throw new Error("AUTH_SECRET is not configured (min 16 chars).");
  }
  return new TextEncoder().encode(secret);
}

/** Human-friendly secure password: XXXX-XXXX-XXXX (72 bits of entropy). */
export function generateSharePassword(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no I/O/0/1
  const bytes = randomBytes(12);
  let out = "";
  for (let i = 0; i < 12; i += 1) {
    out += alphabet[bytes[i]! % alphabet.length];
    if (i === 3 || i === 7) out += "-";
  }
  return out;
}

export function generateShareToken(): string {
  return randomBytes(24).toString("hex");
}

export function shareUrl(token: string): string {
  return `${SITE_URL}/share/${token}`;
}

export async function hashSharePassword(password: string): Promise<string> {
  return hashPassword(password);
}

export async function checkSharePassword(password: string, hash: string): Promise<boolean> {
  return verifyPassword(password, hash);
}

export type ShareViewPayload = {
  purpose: "scan_share";
  shareId: string;
  token: string;
};

export async function signShareView(shareId: string, token: string): Promise<string> {
  return new SignJWT({ purpose: "scan_share", shareId, token })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime(`${SHARE_VIEW_HOURS}h`)
    .sign(getSecret());
}

export async function verifyShareViewToken(jwt: string): Promise<ShareViewPayload | null> {
  try {
    const { payload } = await jwtVerify(jwt, getSecret());
    if (payload.purpose !== "scan_share") return null;
    if (typeof payload.shareId !== "string" || typeof payload.token !== "string") return null;
    return { purpose: "scan_share", shareId: payload.shareId, token: payload.token };
  } catch {
    return null;
  }
}

export function shareCookieOptions(jwt: string) {
  return {
    name: SHARE_COOKIE,
    value: jwt,
    httpOnly: true,
    sameSite: "lax" as const,
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: SHARE_VIEW_HOURS * 60 * 60,
  };
}

export function isShareActive(share: {
  revokedAt: Date | null;
  expiresAt: Date | null;
}): boolean {
  if (share.revokedAt) return false;
  if (share.expiresAt && share.expiresAt.getTime() < Date.now()) return false;
  return true;
}
