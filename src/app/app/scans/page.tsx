import Link from "next/link";
import { Plus, ChevronRight } from "lucide-react";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/auth/guards";
import { riskLabel, type ScanType } from "@/lib/types";
import { SCAN_TYPE_META } from "@/lib/scan-meta";
import { formatDate } from "@/lib/utils";
import { ScansListPoller } from "@/components/ScansListPoller";
import { StatusBadge } from "@/components/StatusBadge";

export const dynamic = "force-dynamic";

export default async function ScansPage() {
  const user = await requireUser();
  const scans = await prisma.scan.findMany({
    where: { target: { userId: user.userId } },
    orderBy: { createdAt: "desc" },
    include: { target: { select: { name: true } }, _count: { select: { findings: true } } },
  });

  const hasRunning = scans.some((s) => s.status === "RUNNING" || s.status === "PENDING");

  return (
    <div className="space-y-6">
      <ScansListPoller hasRunning={hasRunning} />
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Scans</h1>
          <p className="mt-1 text-sm text-[var(--muted)]">
            {scans.length} scan{scans.length === 1 ? "" : "s"} in total.
          </p>
        </div>
        <Link href="/app/scan/new" className="btn-primary">
          <Plus size={16} strokeWidth={2.5} /> New scan
        </Link>
      </div>

      {scans.length === 0 ? (
        <div className="card grid place-items-center gap-3 py-14 text-center">
          <p className="text-sm text-[var(--muted)]">No scans yet.</p>
          <Link href="/app/scan/new" className="btn-primary">
            Start a scan
          </Link>
        </div>
      ) : (
        <div className="card divide-y divide-[var(--border)] overflow-hidden">
          {scans.map((scan) => {
            const meta = SCAN_TYPE_META[scan.type as ScanType] ?? SCAN_TYPE_META.CODE;
            const Icon = meta.icon;
            const { tone } = riskLabel(scan.riskScore);
            return (
              <Link key={scan.id} href={`/app/scans/${scan.id}`} className="flex items-center gap-4 px-4 py-3 hover:bg-[var(--surface-2)]">
                <span className="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-[var(--surface-2)] text-[var(--muted)]">
                  <Icon size={16} />
                </span>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-medium">{scan.target.name}</p>
                  <p className="text-xs text-[var(--muted)]">
                    {meta.label} · {formatDate(scan.createdAt)}
                  </p>
                </div>
                <StatusBadge status={scan.status} />
                <span className="hidden w-20 text-right text-xs text-[var(--muted)] sm:block">
                  {scan._count.findings} finding{scan._count.findings === 1 ? "" : "s"}
                </span>
                {scan.status === "DONE" && (
                  <span className="w-8 text-right text-sm font-semibold" style={{ color: `var(--sev-${tone})` }}>
                    {scan.riskScore}
                  </span>
                )}
                <ChevronRight size={16} className="text-[var(--muted)]" />
              </Link>
            );
          })}
        </div>
      )}
    </div>
  );
}
