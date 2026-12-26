import { Puzzle, MessageSquare, Mail, CreditCard } from "lucide-react";
import { stripeConfigured } from "@/lib/stripe";
import { AI_NAME } from "@/lib/site";

export default function IntegrationsPage() {
  const resend = !!process.env.RESEND_API_KEY?.trim();
  const stripe = stripeConfigured();
  const sentry = !!process.env.SENTRY_DSN?.trim();

  const rows = [
    {
      icon: Mail,
      name: "Resend email",
      detail: resend ? "RESEND_API_KEY set — email alerts available in Settings." : "Set RESEND_API_KEY + EMAIL_FROM.",
      ok: resend,
    },
    {
      icon: MessageSquare,
      name: "Slack",
      detail: "Per-user webhook URL in Settings → Email & Slack notifications.",
      ok: true,
    },
    {
      icon: CreditCard,
      name: "Stripe billing",
      detail: stripe ? "Checkout + webhook plan provisioning ready." : "Set STRIPE_SECRET_KEY + price IDs for checkout.",
      ok: stripe,
    },
    {
      icon: Puzzle,
      name: "Sentry",
      detail: sentry ? "SENTRY_DSN set — server errors reported." : "Optional SENTRY_DSN for error tracking.",
      ok: sentry,
    },
  ];

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Integrations</h1>
        <p className="mt-1 text-sm text-[var(--muted)]">
          Built-in connectors. OSV.dev, Have I Been Pwned and {AI_NAME} (Claude) are always on for scans.
        </p>
      </div>
      <div className="space-y-3">
        {rows.map((r) => {
          const Icon = r.icon;
          return (
            <div key={r.name} className="card flex items-start gap-3 p-4 text-sm">
              <span className="grid h-9 w-9 shrink-0 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
                <Icon size={17} />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold">{r.name}</span>
                  <span className={r.ok ? "badge badge-success" : "badge"}>{r.ok ? "Ready" : "Not configured"}</span>
                </div>
                <p className="mt-1 text-[var(--muted)]">{r.detail}</p>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
