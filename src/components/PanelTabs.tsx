"use client";

import type { LucideIcon } from "lucide-react";

export type PanelTab<T extends string> = {
  id: T;
  label: string;
  icon: LucideIcon;
};

/** Shared tab strip used by the consolidated admin workspaces (Hunts, Recon, Loot). */
export function PanelTabs<T extends string>({
  tabs,
  value,
  onChange,
  label,
}: {
  tabs: PanelTab<T>[];
  value: T;
  onChange: (id: T) => void;
  label: string;
}) {
  return (
    <div role="tablist" aria-label={label} className="mb-6 flex flex-wrap gap-1 border-b border-[var(--border)]">
      {tabs.map((t) => {
        const Icon = t.icon;
        const active = value === t.id;
        return (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(t.id)}
            className={`inline-flex items-center gap-2 rounded-t-md border-b-2 px-3 py-2 text-sm transition-colors ${
              active
                ? "border-[var(--accent)] font-medium text-[var(--accent)]"
                : "border-transparent text-[var(--muted)] hover:text-[var(--foreground)]"
            }`}
          >
            <Icon size={15} />
            {t.label}
          </button>
        );
      })}
    </div>
  );
}
