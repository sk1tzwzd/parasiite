import type { Severity } from "@/lib/types";

const LABEL: Record<Severity, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  INFO: "Info",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const key = severity.toLowerCase();
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold sev-bg-${key}`}
    >
      {LABEL[severity]}
    </span>
  );
}
