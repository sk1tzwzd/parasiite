import Link from "next/link";
import { KeyRound, Bot, Clock, CreditCard, BadgeCheck, Building2 } from "lucide-react";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/auth/guards";
import { NotificationSettingsForm } from "@/components/NotificationSettingsForm";
import { ExploitSettingsForm } from "@/components/ExploitSettingsForm";
import { stripeConfigured } from "@/lib/stripe";
import { anthropicWorkspaceId } from "@/lib/claude";
import { planLabel } from "@/lib/types";

export const dynamic = "force-dynamic";

export default async function SettingsPage() {
  const user = await requireUser();
  const model = process.env.CLAUDE_MODEL || "claude-sonnet-5-5";
  const key = process.env.ANTHROPIC_API_KEY;
  const keyConfigured = !!key && !key.includes("REPLACE_ME");
  const workspace = anthropicWorkspaceId();
  const monitored = await prisma.target.count({
    where: { userId: user.userId, monitoringEnabled: true },
  });
  const billing = stripeConfigured();

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
        <p className="mt-1 text-sm text-[var(--muted)]">Analysis engine, billing and notification configuration.</p>
      </div>

      <div className="card space-y-4 p-5">
        <Row icon={KeyRound} label="Anthropic API key">
          {keyConfigured ? (
            <span className="badge badge-success">Configured</span>
          ) : (
            <span className="text-[var(--danger)]">Not configured — set ANTHROPIC_API_KEY in .env</span>
          )}
        </Row>
        <Row icon={Building2} label="Anthropic workspace ID">
          {workspace ? (
            <span className="badge badge-success">Set</span>
          ) : (
            <span className="text-[var(--muted)]">Not set — required for identity-linked API keys</span>
          )}
        </Row>
        <Row icon={Bot} label="Analysis model">
          <code>{model}</code>
        </Row>
        <Row icon={Clock} label="Monitored targets">
          <span>{monitored}</span>
        </Row>
        <Row icon={BadgeCheck} label="Plan">
          <span className="badge badge-accent">{planLabel(user.plan)}</span>
        </Row>
        <Row icon={CreditCard} label="Stripe billing">
          <span>{billing ? "Configured" : "Not configured (contact-to-subscribe fallback)"}</span>
        </Row>
      </div>

      <NotificationSettingsForm />

      <ExploitSettingsForm initial={user.exploitsEnabled ?? false} />

      <div className="card space-y-3 p-5 text-sm">
        <h2 className="text-base font-semibold">Monitoring</h2>
        <p className="text-[var(--muted)]">
          Monitoring runs only when you trigger it. Turn it on per target under Targets, then use “Check for new
          alerts” on the Alerts page to re-scan every monitored target. There is no background schedule and no
          automatic AI usage.
        </p>
        <Link href="/app/alerts" className="btn-secondary btn-sm inline-flex">
          Open alerts
        </Link>
      </div>
    </div>
  );
}

function Row({ icon: Icon, label, children }: { icon: React.ComponentType<{ size?: number }>; label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 text-sm">
      <span className="flex items-center gap-2 text-[var(--muted)]">
        <Icon size={16} /> {label}
      </span>
      <span className="text-right">{children}</span>
    </div>
  );
}
