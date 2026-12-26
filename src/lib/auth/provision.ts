import { randomBytes } from "node:crypto";
import { SignJWT, jwtVerify } from "jose";
import { prisma } from "@/lib/db";
import { hashPassword } from "@/lib/auth/password";
import { sendEmail } from "@/lib/notify";
import { SITE_URL } from "@/lib/site";
import { normalizePlan, planLabel, type Plan } from "@/lib/types";

function getSecret() {
  const secret = process.env.AUTH_SECRET;
  if (!secret || secret.length < 16) {
    throw new Error("AUTH_SECRET is not configured (min 16 chars).");
  }
  return new TextEncoder().encode(secret);
}

/** Readable temp password: 16 chars, no ambiguous glyphs. */
export function generateTempPassword(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@$%";
  const bytes = randomBytes(16);
  let out = "";
  for (let i = 0; i < 16; i++) out += alphabet[bytes[i]! % alphabet.length];
  return out;
}

export async function signPasswordResetToken(userId: string, email: string): Promise<string> {
  return new SignJWT({ userId, email, purpose: "password_reset" })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("1h")
    .sign(getSecret());
}

export async function verifyPasswordResetToken(
  token: string
): Promise<{ userId: string; email: string } | null> {
  try {
    const { payload } = await jwtVerify(token, getSecret());
    if (payload.purpose !== "password_reset") return null;
    if (typeof payload.userId !== "string" || typeof payload.email !== "string") return null;
    return { userId: payload.userId, email: payload.email };
  } catch {
    return null;
  }
}

function escapeHtml(s: string) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export async function sendWelcomeCredentials(opts: {
  email: string;
  password: string;
  plan: Plan;
}) {
  const loginUrl = `${SITE_URL}/login`;
  const label = planLabel(opts.plan);
  const text = [
    `Welcome to ${label}.`,
    "",
    `Sign in: ${loginUrl}`,
    `Email: ${opts.email}`,
    `Temporary password: ${opts.password}`,
    "",
    "Change this password after you sign in (Settings, or use Forgot password on the login page).",
    "Only scan systems you own or have written permission to test.",
  ].join("\n");

  const html = `
    <p>Welcome to <strong>${escapeHtml(label)}</strong>.</p>
    <p>Your account is ready. Sign in at <a href="${loginUrl}">${escapeHtml(loginUrl)}</a></p>
    <p><strong>Email:</strong> ${escapeHtml(opts.email)}<br/>
    <strong>Temporary password:</strong> <code>${escapeHtml(opts.password)}</code></p>
    <p>Change this password after you sign in. You can also use <em>Forgot password</em> on the login page.</p>
    <p style="color:#666;font-size:12px">Authorized security testing only.</p>
  `;

  return sendEmail({
    to: opts.email,
    subject: `Your ${label} login`,
    text,
    html,
  });
}

export async function sendPlanActivatedEmail(opts: {
  email: string;
  plan: Plan;
}) {
  const loginUrl = `${SITE_URL}/login`;
  const label = planLabel(opts.plan);
  return sendEmail({
    to: opts.email,
    subject: `${label} is active`,
    text: `Your ${label} subscription is active. Sign in at ${loginUrl} with your existing password. Use Forgot password if you need a reset.`,
    html: `<p>Your <strong>${escapeHtml(label)}</strong> subscription is active.</p><p><a href="${loginUrl}">Sign in to PARASIITE</a></p><p>Use <em>Forgot password</em> on the login page if you need a reset.</p>`,
  });
}

export async function sendPasswordResetEmail(opts: { email: string; token: string }) {
  const url = `${SITE_URL}/login?reset=${encodeURIComponent(opts.token)}`;
  return sendEmail({
    to: opts.email,
    subject: "Reset your PARASIITE password",
    text: `Reset your password (link expires in 1 hour):\n${url}\n\nIf you did not request this, ignore this email.`,
    html: `<p>Reset your PARASIITE password (expires in 1 hour):</p><p><a href="${url}">${escapeHtml(url)}</a></p><p>If you did not request this, ignore this email.</p>`,
  });
}

async function notifyAdminProvision(opts: {
  email: string;
  plan: string;
  created: boolean;
  password?: string;
  emailOk: boolean;
  emailError?: string;
}) {
  const admin = process.env.ADMIN_EMAIL?.trim() || "admin@parasiite.local";
  const lines = [
    `New Stripe subscriber: ${opts.email}`,
    `Plan: ${opts.plan}`,
    `Account: ${opts.created ? "created" : "existing upgraded"}`,
    `Welcome email: ${opts.emailOk ? "sent" : `FAILED (${opts.emailError || "unknown"})`}`,
  ];
  if (!opts.emailOk && opts.password) {
    lines.push(`Temporary password (send manually): ${opts.password}`);
  }
  await sendEmail({
    to: admin,
    subject: `[PARASIITE] ${opts.created ? "New" : "Upgraded"} subscriber ${opts.email}`,
    text: lines.join("\n"),
    html: `<pre>${escapeHtml(lines.join("\n"))}</pre>`,
  });
}

/**
 * After successful Stripe Checkout: upgrade existing user or create a new one and email credentials.
 */
export async function provisionFromCheckout(opts: {
  userId?: string | null;
  email?: string | null;
  plan: Plan;
  interval: "month" | "year";
  stripeCustomerId?: string | null;
  stripeSubscriptionId?: string | null;
}) {
  const plan = normalizePlan(opts.plan);
  const billingInterval = opts.interval;
  const stripeData = {
    billingInterval,
    stripeCustomerId: opts.stripeCustomerId || undefined,
    stripeSubscriptionId: opts.stripeSubscriptionId || undefined,
    status: "ACTIVE" as const,
    plan,
  };

  if (opts.userId) {
    const user = await prisma.user.update({
      where: { id: opts.userId },
      data: stripeData,
    });
    await sendPlanActivatedEmail({ email: user.email, plan });
    return { userId: user.id, email: user.email, created: false };
  }

  const email = opts.email?.trim().toLowerCase();
  if (!email || !email.includes("@")) {
    throw new Error("Checkout completed without email or userId — cannot provision.");
  }

  const existing = await prisma.user.findUnique({ where: { email } });
  if (existing) {
    await prisma.user.update({
      where: { id: existing.id },
      data: stripeData,
    });
    const mail = await sendPlanActivatedEmail({ email, plan });
    await notifyAdminProvision({
      email,
      plan,
      created: false,
      emailOk: mail.ok,
      emailError: mail.ok ? undefined : mail.error,
    });
    return { userId: existing.id, email, created: false };
  }

  const password = generateTempPassword();
  const passwordHash = await hashPassword(password);
  const user = await prisma.user.create({
    data: {
      email,
      passwordHash,
      role: "USER",
      ...stripeData,
    },
  });

  const mail = await sendWelcomeCredentials({ email, password, plan });
  await notifyAdminProvision({
    email,
    plan,
    created: true,
    password: mail.ok ? undefined : password,
    emailOk: mail.ok,
    emailError: mail.ok ? undefined : mail.error,
  });

  if (!mail.ok) {
    console.error(
      "[provision] welcome email failed for",
      email,
      mail.error,
      "| TEMP_PASSWORD (send manually):",
      password
    );
  }

  return { userId: user.id, email, created: true, emailSent: mail.ok };
}
