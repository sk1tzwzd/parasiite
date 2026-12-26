import { NextResponse } from "next/server";
import { z } from "zod";
import { getSession } from "@/lib/auth/session";
import { createCheckoutSession, stripeConfigured } from "@/lib/stripe";
import { prisma } from "@/lib/db";
import { clientIp, rateLimit } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";

const schema = z.object({
  plan: z.enum(["OPS", "AGENCY"]),
  interval: z.enum(["month", "year"]),
  email: z.string().email().max(200).optional(),
  /** Editorial content slug or another short first-party attribution token. */
  content: z.string().trim().min(1).max(120).regex(/^[a-z0-9][a-z0-9-]*$/).optional(),
});

export async function GET() {
  return NextResponse.json({ configured: stripeConfigured() });
}

export async function POST(req: Request) {
  if (!stripeConfigured()) {
    return NextResponse.json(
      { error: "Stripe is not configured yet. Contact hello@parasiite.local to subscribe." },
      { status: 503 }
    );
  }

  const ip = clientIp(req);
  const hit = rateLimit(`checkout:${ip}`, 10, 60_000);
  if (!hit.ok) {
    return NextResponse.json(
      { error: "Too many checkout attempts. Try again shortly." },
      { status: 429, headers: { "Retry-After": String(hit.retryAfterSec) } }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  const session = await getSession();

  if (session) {
    const dbUser = await prisma.user.findUnique({
      where: { id: session.userId },
      select: { email: true, stripeCustomerId: true, status: true },
    });
    if (!dbUser || dbUser.status !== "ACTIVE") {
      return NextResponse.json({ error: "User not found" }, { status: 404 });
    }
    try {
      const checkout = await createCheckoutSession({
        userId: session.userId,
        email: dbUser.email,
        plan: parsed.data.plan,
        interval: parsed.data.interval,
        customerId: dbUser.stripeCustomerId,
        content: parsed.data.content,
      });
      return NextResponse.json({ url: checkout.url });
    } catch (e) {
      return NextResponse.json(
        { error: e instanceof Error ? e.message : "Checkout failed" },
        { status: 500 }
      );
    }
  }

  // Guest checkout — email required; account is created after payment via webhook
  const email = parsed.data.email?.trim().toLowerCase();
  if (!email) {
    return NextResponse.json(
      { error: "Enter your email to continue to checkout." },
      { status: 400 }
    );
  }

  const existing = await prisma.user.findUnique({
    where: { email },
    select: { id: true, status: true, stripeCustomerId: true },
  });
  if (existing?.status === "DISABLED") {
    return NextResponse.json({ error: "This account is disabled. Contact support." }, { status: 403 });
  }

  try {
    const checkout = await createCheckoutSession({
      // If they already have an account, attach userId so we upgrade instead of creating a duplicate
      userId: existing?.id || null,
      email,
      plan: parsed.data.plan,
      interval: parsed.data.interval,
      customerId: existing?.stripeCustomerId || null,
      content: parsed.data.content,
    });
    return NextResponse.json({ url: checkout.url });
  } catch (e) {
    return NextResponse.json(
      { error: e instanceof Error ? e.message : "Checkout failed" },
      { status: 500 }
    );
  }
}
