import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { getStripe } from "@/lib/stripe";
import { provisionFromCheckout } from "@/lib/auth/provision";
import { normalizePlan } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function POST(req: Request) {
  const stripe = getStripe();
  const secret = process.env.STRIPE_WEBHOOK_SECRET?.trim();
  if (!stripe || !secret) {
    return NextResponse.json({ error: "Stripe webhook not configured" }, { status: 503 });
  }

  const sig = req.headers.get("stripe-signature");
  if (!sig) return NextResponse.json({ error: "Missing signature" }, { status: 400 });

  const raw = await req.text();
  let event;
  try {
    event = stripe.webhooks.constructEvent(raw, sig, secret);
  } catch {
    return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  }

  if (event.type === "checkout.session.completed") {
    const session = event.data.object as {
      metadata?: { userId?: string; plan?: string; interval?: string; email?: string };
      customer?: string | null;
      subscription?: string | null;
      customer_email?: string | null;
      customer_details?: { email?: string | null } | null;
    };
    const plan = normalizePlan(session.metadata?.plan);
    const interval = session.metadata?.interval === "year" ? "year" : "month";
    const email =
      session.metadata?.email ||
      session.customer_details?.email ||
      session.customer_email ||
      null;

    try {
      const result = await provisionFromCheckout({
        userId: session.metadata?.userId || null,
        email,
        plan,
        interval,
        stripeCustomerId: typeof session.customer === "string" ? session.customer : null,
        stripeSubscriptionId: typeof session.subscription === "string" ? session.subscription : null,
      });

      // Keep subscription metadata in sync for cancel handling
      if (typeof session.subscription === "string" && result.userId) {
        try {
          await stripe.subscriptions.update(session.subscription, {
            metadata: {
              userId: result.userId,
              plan,
              interval,
              email: result.email,
            },
          });
        } catch {
          // non-fatal
        }
      }
    } catch (e) {
      console.error("[stripe webhook] provision failed", e);
      return NextResponse.json(
        { error: e instanceof Error ? e.message : "Provision failed" },
        { status: 500 }
      );
    }
  }

  if (event.type === "customer.subscription.deleted") {
    const sub = event.data.object as { id?: string; metadata?: { userId?: string } };
    const userId = sub.metadata?.userId;
    if (userId) {
      await prisma.user.update({
        where: { id: userId },
        data: { plan: "OPS", stripeSubscriptionId: null },
      });
    } else if (sub.id) {
      await prisma.user.updateMany({
        where: { stripeSubscriptionId: sub.id },
        data: { plan: "OPS", stripeSubscriptionId: null },
      });
    }
  }

  return NextResponse.json({ received: true });
}
