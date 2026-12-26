"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Check, Sparkles, Loader2, Briefcase } from "lucide-react";
import type { Plan } from "@/lib/types";

const OPS_FEATURES = [
  "Attack-surface discovery with scoped presets and dorks",
  "SQLi, XSS, LFI, SSRF, auth and rate-limit checks",
  "Bounded proof campaigns with typed access proof",
  "Read-only database checks and capped evidence extracts",
  "Exposed secrets, public-index sweeps and packed .git recovery",
  "Encrypted credential inventory, read-only validation and exports",
  "Public wallet-address derivation and read-only balance checks",
  "Scheduled hunts with daily evidence targets",
];

const AGENCY_FEATURES = [
  "Everything in PARASIITE Ops",
  "Leads CRM for inbound + outbound prospects",
  "On-demand lead finder across 7 public job boards, qualified by Claude",
  "Save scan contacts as leads",
  "Pipeline statuses: new → contacted → qualified → won",
  "Team seats for operators under your org",
  "Priority support for client engagements",
];

export function PricingCards() {
  const [annual, setAnnual] = useState(true);
  const [stripeOk, setStripeOk] = useState(false);
  const [loggedIn, setLoggedIn] = useState(false);
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState<Plan | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/billing/checkout")
      .then((r) => r.json())
      .then((d) => setStripeOk(!!d.configured))
      .catch(() => setStripeOk(false));
    fetch("/api/auth/me", { cache: "no-store" })
      .then((r) => {
        if (r.ok) setLoggedIn(true);
      })
      .catch(() => setLoggedIn(false));
  }, []);

  const opsPrice = annual ? 5000 : 500;
  const agencyPrice = annual ? 12999 : 1299;
  const period = annual ? "/ year" : "/ month";
  const interval = annual ? "year" : "month";

  async function checkout(plan: Plan) {
    setError(null);
    if (!loggedIn) {
      const trimmed = email.trim();
      if (!trimmed || !trimmed.includes("@")) {
        setError("Enter your email above, then choose a plan. We’ll create your login after payment.");
        return;
      }
    }
    setBusy(plan);
    try {
      const content = new URLSearchParams(window.location.search).get("content")?.trim();
      const res = await fetch("/api/billing/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          plan,
          interval,
          ...(content ? { content: content.slice(0, 120) } : {}),
          ...(loggedIn ? {} : { email: email.trim().toLowerCase() }),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.url) {
        setError(data.error || "Checkout unavailable.");
        return;
      }
      window.location.href = data.url;
    } catch {
      setError("Checkout failed.");
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="mx-auto max-w-4xl">
      <div className="mb-8 flex justify-center">
        <div className="inline-flex gap-1 rounded-full border bg-[var(--surface)] p-1">
          <button type="button" onClick={() => setAnnual(false)} className={`chip !border-transparent ${!annual ? "chip-active" : ""}`}>
            Monthly
          </button>
          <button type="button" onClick={() => setAnnual(true)} className={`chip !border-transparent ${annual ? "chip-active" : ""}`}>
            Annual <span className="opacity-70">· save ~16%</span>
          </button>
        </div>
      </div>

      {!loggedIn && stripeOk && (
        <div className="mx-auto mb-8 max-w-md">
          <label className="block space-y-1.5 text-center">
            <span className="label">Email for your login</span>
            <input
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@company.com"
              className="input"
            />
          </label>
          <p className="mt-2 text-center text-xs text-[var(--muted)]">
            Pay with Stripe — we create your account and email a temporary password to this address.
          </p>
        </div>
      )}

      {error && <p className="mb-4 text-center text-sm text-[var(--danger)]">{error}</p>}

      <div className="grid gap-6 md:grid-cols-2">
        <PlanCard
          eyebrow="PARASIITE Ops"
          title="Security suite"
          blurb={`For owners and testers checking their own web apps, APIs and infrastructure: discovery, vulnerability scans, bounded proof, read-only extracts and encrypted evidence.`}
          price={opsPrice}
          period={period}
          features={OPS_FEATURES}
          icon={Check}
          stripeOk={stripeOk}
          busy={busy === "OPS"}
          disabled={busy !== null}
          onSubscribe={() => checkout("OPS")}
          cta="Subscribe to Ops"
        />
        <PlanCard
          eyebrow="PARASIITE Agency"
          title="Leads + team"
          blurb="For studios and freelancers running security work for clients: client hunts, evidence, prospects and team seats."
          price={agencyPrice}
          period={period}
          features={AGENCY_FEATURES}
          icon={Briefcase}
          stripeOk={stripeOk}
          busy={busy === "AGENCY"}
          disabled={busy !== null}
          onSubscribe={() => checkout("AGENCY")}
          cta="Subscribe to Agency"
          badge="Most popular"
          featured
        />
      </div>
      <p className="mt-6 text-center text-xs text-[var(--muted)]">
        {stripeOk
          ? loggedIn
            ? "Secure checkout via Stripe — upgrades your current account."
            : "Secure checkout via Stripe — login emailed after payment."
          : "Online checkout is not enabled yet — contact us to subscribe."}
        {!stripeOk && (
          <>
            {" "}
            <Link href="/login" className="text-[var(--accent)] hover:underline">
              Sign in
            </Link>
          </>
        )}
      </p>
    </div>
  );
}

function PlanCard({
  eyebrow,
  title,
  blurb,
  price,
  period,
  features,
  icon: Icon,
  stripeOk,
  busy,
  disabled,
  onSubscribe,
  cta,
  badge,
  featured,
}: {
  eyebrow: string;
  title: string;
  blurb: string;
  price: number;
  period: string;
  features: string[];
  icon: typeof Check;
  stripeOk: boolean;
  busy: boolean;
  disabled: boolean;
  onSubscribe: () => void;
  cta: string;
  badge?: string;
  featured?: boolean;
}) {
  return (
    <div className={`card relative p-7 ${featured ? "ring-1 ring-[var(--accent)]" : ""}`}>
      {badge && (
        <div className="badge badge-accent absolute right-4 top-4">
          <Sparkles size={12} /> {badge}
        </div>
      )}
      <p className="eyebrow">{eyebrow}</p>
      <h3 className="mt-2 text-xl font-semibold">{title}</h3>
      <p className="mt-2 text-sm text-[var(--muted)]">{blurb}</p>
      <div className="mt-6 flex items-end gap-2">
        <span className="text-4xl font-semibold tracking-tight text-[var(--foreground)]">${price.toLocaleString()}</span>
        <span className="mb-1.5 text-sm text-[var(--muted)]">{period}</span>
      </div>
      <ul className="mt-6 space-y-2.5">
        {features.map((f) => (
          <li key={f} className="flex items-start gap-2.5 text-sm text-[var(--foreground-2)]">
            <Icon size={15} className="mt-0.5 shrink-0 text-[var(--success)]" />
            {f}
          </li>
        ))}
      </ul>
      {stripeOk ? (
        <button type="button" disabled={disabled} onClick={onSubscribe} className="btn-primary mt-7 w-full py-3">
          {busy ? <Loader2 size={16} className="animate-spin" /> : null}
          {cta}
        </button>
      ) : (
        <a href="mailto:hello@parasiite.local?subject=PARASIITE%20subscription" className="btn-primary mt-7 w-full py-3">
          Contact to subscribe
        </a>
      )}
    </div>
  );
}
