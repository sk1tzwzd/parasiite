import Stripe from "stripe";
import { SITE_URL } from "@/lib/site";
import type { Plan } from "@/lib/types";

export function getStripe(): Stripe | null {
  const key = process.env.STRIPE_SECRET_KEY?.trim();
  if (!key) return null;
  return new Stripe(key);
}

export function stripeConfigured(): boolean {
  return !!(
    process.env.STRIPE_SECRET_KEY?.trim() &&
    process.env.STRIPE_PRICE_OPS_MONTHLY?.trim() &&
    process.env.STRIPE_PRICE_OPS_YEARLY?.trim() &&
    process.env.STRIPE_PRICE_AGENCY_MONTHLY?.trim() &&
    process.env.STRIPE_PRICE_AGENCY_YEARLY?.trim()
  );
}

export function priceIdFor(plan: Plan, interval: "month" | "year"): string | null {
  const map = {
    OPS: {
      month: process.env.STRIPE_PRICE_OPS_MONTHLY,
      year: process.env.STRIPE_PRICE_OPS_YEARLY,
    },
    AGENCY: {
      month: process.env.STRIPE_PRICE_AGENCY_MONTHLY,
      year: process.env.STRIPE_PRICE_AGENCY_YEARLY,
    },
  } as const;
  return map[plan][interval]?.trim() || null;
}

export async function createCheckoutSession(opts: {
  userId?: string | null;
  email: string;
  plan: Plan;
  interval: "month" | "year";
  customerId?: string | null;
  /** First-party article/placement attribution; never raw query strings or PII. */
  content?: string;
}) {
  const stripe = getStripe();
  if (!stripe) throw new Error("Stripe is not configured.");
  const price = priceIdFor(opts.plan, opts.interval);
  if (!price) throw new Error("Stripe price IDs are not configured.");

  const metadata: Record<string, string> = {
    plan: opts.plan,
    interval: opts.interval,
    email: opts.email.toLowerCase(),
  };
  if (opts.userId) metadata.userId = opts.userId;
  if (opts.content) metadata.content = opts.content;

  const successUrl = opts.userId
    ? `${SITE_URL}/app/settings?billing=success`
    : `${SITE_URL}/login?billing=success&email=${encodeURIComponent(opts.email)}`;

  return stripe.checkout.sessions.create({
    mode: "subscription",
    customer: opts.customerId || undefined,
    customer_email: opts.customerId ? undefined : opts.email,
    line_items: [{ price, quantity: 1 }],
    success_url: successUrl,
    cancel_url: `${SITE_URL}/#pricing`,
    metadata,
    subscription_data: {
      metadata,
    },
    allow_promotion_codes: true,
  });
}
