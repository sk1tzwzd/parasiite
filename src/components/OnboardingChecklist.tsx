"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { CheckCircle2, Circle, X } from "lucide-react";

const STEPS = [
  { id: "scan", label: "Run your first scan", href: "/app/scan/new" },
  { id: "alerts", label: "Check alerts", href: "/app/alerts" },
  { id: "leads", label: "Open the Leads CRM", href: "/app/leads" },
  { id: "notify", label: "Configure email / Slack notifications", href: "/app/settings" },
];

export function OnboardingChecklist({ plan }: { plan: string }) {
  const [open, setOpen] = useState(false);
  const [done, setDone] = useState<Record<string, boolean>>({});

  useEffect(() => {
    fetch("/api/auth/me")
      .then((r) => r.json())
      .then((d) => {
        if (d.user && d.user.onboardingDone === false) setOpen(true);
      })
      .catch(() => {});
    try {
      setDone(JSON.parse(localStorage.getItem("parasiite_onboarding") || "{}"));
    } catch {
      /* ignore */
    }
  }, []);

  function toggle(id: string) {
    const next = { ...done, [id]: !done[id] };
    setDone(next);
    localStorage.setItem("parasiite_onboarding", JSON.stringify(next));
  }

  async function dismiss() {
    setOpen(false);
    await fetch("/api/onboarding", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ done: true }),
    });
  }

  if (!open) return null;

  const steps = plan === "AGENCY" ? STEPS : STEPS.filter((s) => s.id !== "leads");

  return (
    <div className="card relative mb-6 p-5">
      <button
        type="button"
        onClick={dismiss}
        className="btn-ghost btn-sm absolute right-3 top-3"
        aria-label="Dismiss"
      >
        <X size={16} />
      </button>
      <p className="eyebrow">Get started</p>
      <h2 className="mt-1 text-base font-semibold">First-run checklist</h2>
      <ul className="mt-4 space-y-2">
        {steps.map((s) => (
          <li key={s.id} className="flex items-center gap-2 text-sm">
            <button
              type="button"
              onClick={() => toggle(s.id)}
              className={done[s.id] ? "text-[var(--success)]" : "text-[var(--muted)]"}
              aria-label={done[s.id] ? "Mark as not done" : "Mark as done"}
            >
              {done[s.id] ? <CheckCircle2 size={16} /> : <Circle size={16} />}
            </button>
            <Link href={s.href} className="text-[var(--foreground-2)] hover:text-[var(--accent)]">
              {s.label}
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}
