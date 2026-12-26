import { ArrowDownRight, ArrowUpRight } from "lucide-react";
import { Sparkline } from "./Sparkline";

export function StatCard({
  icon: Icon,
  label,
  value,
  delta,
  sparkData,
  color,
  invertTrend = false,
}: {
  icon: React.ComponentType<{ size?: number }>;
  label: string;
  value: number | string;
  delta: number | null;
  sparkData: number[];
  color: string;
  invertTrend?: boolean;
}) {
  const good = delta === null ? true : invertTrend ? delta <= 0 : delta >= 0;
  const Arrow = (delta ?? 0) >= 0 ? ArrowUpRight : ArrowDownRight;

  return (
    <div className="card card-interactive p-4">
      <div className="flex items-center gap-2 text-[var(--muted)]">
        <Icon size={15} />
        <span className="text-xs font-medium">{label}</span>
      </div>
      <p className="mt-1.5 text-2xl font-semibold tracking-tight">{value}</p>
      {delta !== null && (
        <p
          className={`mt-1 flex items-center gap-1 text-xs ${
            good ? "text-[var(--success)]" : "text-[var(--danger)]"
          }`}
        >
          <Arrow size={13} />
          {Math.abs(delta)}% <span className="text-[var(--muted)]">vs last 7 days</span>
        </p>
      )}
      <div className="mt-2 h-11">
        <Sparkline data={sparkData.length ? sparkData : [0, 0]} color={color} />
      </div>
    </div>
  );
}
