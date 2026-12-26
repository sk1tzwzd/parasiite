import Link from "next/link";
import { Plus } from "lucide-react";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/auth/guards";
import { riskLabel, type ScanType } from "@/lib/types";
import { SCAN_TYPE_META } from "@/lib/scan-meta";
import { MonitorControls } from "@/components/MonitorControls";
import { DeleteButton } from "@/components/DeleteButton";
import { formatDate } from "@/lib/utils";

export const dynamic = "force-dynamic";

export default async function TargetsPage() {
  const user = await requireUser();
  // Separate queries instead of nested `scans: { take: 1 }` relation: the nested relation
  // panics Prisma's SQLite query engine ("no entry found for key") at current data volume.
  const [targets, doneScans, scanCounts] = await Promise.all([
    prisma.target.findMany({ where: { userId: user.userId }, orderBy: { createdAt: "desc" } }),
    prisma.scan.findMany({
      where: { target: { userId: user.userId }, status: "DONE" },
      orderBy: { createdAt: "desc" },
      select: { id: true, targetId: true, riskScore: true },
    }),
    prisma.scan.groupBy({
      by: ["targetId"],
      where: { target: { userId: user.userId } },
      _count: { _all: true },
    }),
  ]);
  const latestByTarget = new Map<string, { id: string; riskScore: number }>();
  for (const s of doneScans) {
    if (!latestByTarget.has(s.targetId)) latestByTarget.set(s.targetId, { id: s.id, riskScore: s.riskScore });
  }
  const countByTarget = new Map<string, number>(scanCounts.map((c) => [c.targetId, c._count._all]));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Targets</h1>
          <p className="mt-1 max-w-xl text-sm text-[var(--muted)]">
            Systems you scan. Targets with monitoring on are re-scanned when you click “Check for new alerts” on the
            Alerts page — nothing runs on a schedule.
          </p>
        </div>
        <Link href="/app/scan/new" className="btn-primary">
          <Plus size={16} strokeWidth={2.5} /> New scan
        </Link>
      </div>

      {targets.length === 0 ? (
        <div className="card grid place-items-center gap-3 py-14 text-center">
          <p className="text-sm text-[var(--muted)]">No targets yet.</p>
          <Link href="/app/scan/new" className="btn-primary">
            Create one
          </Link>
        </div>
      ) : (
        <div className="space-y-3">
          {targets.map((t) => {
            const meta = SCAN_TYPE_META[t.type as ScanType] ?? SCAN_TYPE_META.CODE;
            const Icon = meta.icon;
            const latest = latestByTarget.get(t.id);
            const scanCount = countByTarget.get(t.id) ?? 0;
            const score = latest?.riskScore ?? 0;
            const { tone } = riskLabel(score);
            const latestScanId = latest?.id;
            return (
              <div key={t.id} className="card flex flex-wrap items-center gap-4 p-4">
                <span className="grid h-10 w-10 shrink-0 place-items-center rounded-lg bg-[var(--surface-2)] text-[var(--muted)]">
                  <Icon size={17} />
                </span>
                <div className="min-w-0 flex-1">
                  {latestScanId ? (
                    <Link href={`/app/scans/${latestScanId}`} className="block truncate text-sm font-medium hover:text-[var(--accent)]">
                      {t.name}
                    </Link>
                  ) : (
                    <span className="block truncate text-sm font-medium">{t.name}</span>
                  )}
                  <p className="text-xs text-[var(--muted)]">
                    {meta.short}
                    {t.reference ? ` · ${t.reference}` : ""} · {scanCount} scan{scanCount === 1 ? "" : "s"}
                    {t.lastScannedAt ? ` · last ${formatDate(t.lastScannedAt)}` : ""}
                  </p>
                </div>
                {latest && (
                  <div className="flex items-center gap-2">
                    <div className="h-1.5 w-20 overflow-hidden rounded-full bg-[var(--surface-2)]">
                      <div className="h-full rounded-full" style={{ width: `${score}%`, background: `var(--sev-${tone})` }} />
                    </div>
                    <span className="w-7 text-right text-sm font-semibold" style={{ color: `var(--sev-${tone})` }}>
                      {score}
                    </span>
                  </div>
                )}
                <MonitorControls targetId={t.id} enabled={t.monitoringEnabled} canMonitor={!!t.scanConfig} />
                <DeleteButton
                  url={`/api/targets/${t.id}`}
                  confirmMessage={`Delete "${t.name}" and all of its scans and alerts? This cannot be undone.`}
                />
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
