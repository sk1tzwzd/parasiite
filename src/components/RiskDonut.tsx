"use client";

import { Cell, Pie, PieChart, ResponsiveContainer } from "recharts";
import { SEVERITIES, type Severity } from "@/lib/types";

const COLORS: Record<Severity, string> = {
  CRITICAL: "var(--sev-critical)",
  HIGH: "var(--sev-high)",
  MEDIUM: "var(--sev-medium)",
  LOW: "var(--sev-low)",
  INFO: "var(--sev-info)",
};

const LABEL: Record<Severity, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  INFO: "Info",
};

export function RiskDonut({ counts }: { counts: Record<Severity, number> }) {
  const total = SEVERITIES.reduce((a, s) => a + (counts[s] ?? 0), 0);
  const data = SEVERITIES.map((s) => ({ key: s, value: counts[s] ?? 0 })).filter((d) => d.value > 0);

  return (
    <div className="flex items-center gap-5">
      <div className="relative h-[180px] w-[180px] shrink-0">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={total === 0 ? [{ key: "empty", value: 1 }] : data}
              dataKey="value"
              nameKey="key"
              innerRadius={58}
              outerRadius={82}
              paddingAngle={total === 0 ? 0 : 2}
              stroke="none"
              isAnimationActive={false}
            >
              {(total === 0 ? [{ key: "empty" }] : data).map((d) => (
                <Cell key={d.key} fill={total === 0 ? "var(--border)" : COLORS[d.key as Severity]} />
              ))}
            </Pie>
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-semibold tracking-tight">{total}</span>
          <span className="text-xs text-[var(--muted)]">findings</span>
        </div>
      </div>
      <ul className="flex-1 space-y-2 text-sm">
        {SEVERITIES.map((s) => {
          const value = counts[s] ?? 0;
          const pct = total ? Math.round((value / total) * 100) : 0;
          return (
            <li key={s} className="flex items-center gap-2">
              <span className="inline-block h-2.5 w-2.5 rounded-full" style={{ background: COLORS[s] }} />
              <span className="flex-1 text-[var(--muted)]">{LABEL[s]}</span>
              <span className="font-medium">{value}</span>
              <span className="w-10 text-right text-xs text-[var(--muted)]">{pct}%</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
