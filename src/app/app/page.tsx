import Link from "next/link";
import { Plus, ShieldAlert, ShieldCheck, Activity, Gauge, ChevronRight } from "lucide-react";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/auth/guards";
import { SEVERITIES, riskLabel, type Severity, type ScanType } from "@/lib/types";
import { SCAN_TYPE_META } from "@/lib/scan-meta";
import { AI_NAME } from "@/lib/site";
import { StatCard } from "@/components/StatCard";
import { RiskDonut } from "@/components/RiskDonut";
import { RiskGauge } from "@/components/RiskGauge";
import { StatusBadge } from "@/components/StatusBadge";
import { OnboardingChecklist } from "@/components/OnboardingChecklist";
import { dailyCounts, cumulativeCounts, weeklyDelta } from "@/lib/stats";
import { formatDate } from "@/lib/utils";

export const dynamic = "force-dynamic";

const SEV_TONE: Record<Severity, string> = {
  CRITICAL: "sev-bg-critical",
  HIGH: "sev-bg-high",
  MEDIUM: "sev-bg-medium",
  LOW: "sev-bg-low",
  INFO: "sev-bg-info",
};

function topSeverity(findings: { severity: string }[]): Severity {
  for (const s of SEVERITIES) if (findings.some((f) => f.severity === s)) return s;
  return "INFO";
}

export default async function DashboardPage() {
  const user = await requireUser();
  const scope = { target: { userId: user.userId } };

  const [scans, findings, targets, allScansMeta, latestScoredScans] = await Promise.all([
    prisma.scan.findMany({
      where: scope,
      orderBy: { createdAt: "desc" },
      take: 6,
      include: { target: { select: { name: true } }, findings: { select: { severity: true } } },
    }),
    prisma.finding.findMany({
      where: { scan: scope },
      select: { severity: true, createdAt: true },
    }),
    // Scalar-only query. The nested `scans: { take: 1 }` relation panics Prisma's SQLite
    // query engine ("no entry found for key") with the current data volume.
    prisma.target.findMany({ where: { userId: user.userId } }),
    prisma.scan.findMany({
      where: scope,
      select: { createdAt: true, riskScore: true, status: true },
    }),
    prisma.scan.findMany({
      where: { target: { userId: user.userId }, status: "DONE" },
      orderBy: { createdAt: "desc" },
      select: { targetId: true, riskScore: true },
    }),
  ]);

  // Latest DONE scan risk score per target (first row wins; ordered newest-first).
  const latestRiskByTarget = new Map<string, number>();
  for (const s of latestScoredScans) {
    if (!latestRiskByTarget.has(s.targetId)) latestRiskByTarget.set(s.targetId, s.riskScore);
  }

  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) counts[f.severity as Severity] = (counts[f.severity as Severity] ?? 0) + 1;

  const doneScans = allScansMeta.filter((s) => s.status === "DONE");
  const avgRisk = doneScans.length ? Math.round(doneScans.reduce((a, s) => a + s.riskScore, 0) / doneScans.length) : 0;
  const criticalHigh = counts.CRITICAL + counts.HIGH;

  // Sparkline + trend series from real data.
  const scanDates = allScansMeta.map((s) => s.createdAt);
  const targetDates = targets.map((t) => t.createdAt);
  const critHighDates = findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").map((f) => f.createdAt);
  const riskSeries = (() => {
    const perDay = new Array(7).fill(0).map(() => [] as number[]);
    const day = 86_400_000;
    const start = new Date();
    start.setHours(0, 0, 0, 0);
    const s0 = start.getTime() - 6 * day;
    for (const sc of doneScans) {
      const idx = Math.floor((new Date(sc.createdAt).getTime() - s0) / day);
      if (idx >= 0 && idx < 7) perDay[idx].push(sc.riskScore);
    }
    return perDay.map((arr) => (arr.length ? Math.round(arr.reduce((a, b) => a + b, 0) / arr.length) : 0));
  })();

  const topRisky = targets
    .map((t) => ({ id: t.id, name: t.name, score: latestRiskByTarget.get(t.id) ?? 0 }))
    .filter((t) => t.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, 5);

  const { label: riskWord, tone: riskTone } = riskLabel(avgRisk);
  const monitored = targets.filter((t) => t.monitoringEnabled).length;

  return (
    <div className="space-y-6">
      <OnboardingChecklist plan={user.plan} />
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
          <p className="mt-1 text-sm text-[var(--muted)]">
            Code · Web · Dependencies · Passwords · Network · AI/GPU Infra · AI/LLM · Secrets — analysed by {AI_NAME}
          </p>
        </div>
        <Link href="/app/scan/new" className="btn-primary">
          <Plus size={16} strokeWidth={2.5} /> New scan
        </Link>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard icon={Activity} label="Total scans" value={allScansMeta.length} delta={weeklyDelta(scanDates)} sparkData={cumulativeCounts(scanDates)} color="var(--accent)" />
        <StatCard icon={ShieldCheck} label="Targets" value={targets.length} delta={weeklyDelta(targetDates)} sparkData={cumulativeCounts(targetDates)} color="var(--accent-2)" />
        <StatCard icon={ShieldAlert} label="Critical + high findings" value={criticalHigh} delta={weeklyDelta(critHighDates)} sparkData={dailyCounts(critHighDates)} color="var(--sev-critical)" invertTrend />
        <StatCard icon={Gauge} label="Average risk score" value={avgRisk} delta={null} sparkData={riskSeries} color="var(--sev-medium)" invertTrend />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="card p-5">
          <h2 className="mb-4 text-sm font-semibold">Risk overview</h2>
          <div className="flex items-center gap-5">
            <RiskGauge score={avgRisk} />
            <div className="flex-1">
              <p className="text-lg font-semibold">
                Your environment is{" "}
                <span style={{ color: `var(--sev-${riskTone})` }}>{riskWord.toLowerCase()} risk</span>.
              </p>
              <p className="mt-1 text-sm text-[var(--muted)]">
                {monitored > 0
                  ? `${monitored} monitored target${monitored === 1 ? "" : "s"}. Use “Check for new alerts” on the Alerts page to re-scan them and surface new findings.`
                  : "Turn monitoring on for a target, then re-scan it from the Alerts page whenever you want."}
              </p>
              <Link href="/app/alerts" className="btn-secondary btn-sm mt-3">
                Open alerts <ChevronRight size={13} />
              </Link>
            </div>
          </div>
        </div>

        <div className="card p-5">
          <h2 className="mb-4 text-sm font-semibold">Findings by severity</h2>
          <RiskDonut counts={counts} />
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="card p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold">Recent scans</h2>
            <Link href="/app/scans" className="text-xs font-medium text-[var(--accent)] hover:underline">
              View all
            </Link>
          </div>
          {scans.length === 0 ? (
            <EmptyState />
          ) : (
            <ul className="divide-y divide-[var(--border)]">
              {scans.map((scan) => {
                const meta = SCAN_TYPE_META[scan.type as ScanType] ?? SCAN_TYPE_META.CODE;
                const Icon = meta.icon;
                const sev = topSeverity(scan.findings);
                return (
                  <li key={scan.id}>
                    <Link href={`/app/scans/${scan.id}`} className="-mx-2 flex items-center gap-3 rounded-lg px-2 py-2.5 hover:bg-[var(--surface-2)]">
                      <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-[var(--surface-2)] text-[var(--muted)]">
                        <Icon size={15} />
                      </span>
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm font-medium">{scan.target.name}</p>
                        <p className="text-xs text-[var(--muted)]">
                          {meta.label} · {formatDate(scan.createdAt)}
                        </p>
                      </div>
                      {scan.status === "DONE" ? (
                        <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ${SEV_TONE[sev]}`}>
                          {sev[0] + sev.slice(1).toLowerCase()}
                        </span>
                      ) : (
                        <StatusBadge status={scan.status} />
                      )}
                      <ChevronRight size={15} className="text-[var(--muted)]" />
                    </Link>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <div className="card p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold">Highest-risk targets</h2>
            <Link href="/app/targets" className="text-xs font-medium text-[var(--accent)] hover:underline">
              View all
            </Link>
          </div>
          {topRisky.length === 0 ? (
            <p className="py-8 text-center text-sm text-[var(--muted)]">No scored targets yet.</p>
          ) : (
            <ul className="space-y-3.5">
              {topRisky.map((t) => {
                const { tone } = riskLabel(t.score);
                return (
                  <li key={t.id} className="flex items-center gap-3">
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium">{t.name}</p>
                      <p className="text-xs text-[var(--muted)]">Score: {t.score}/100</p>
                    </div>
                    <div className="h-1.5 w-28 overflow-hidden rounded-full bg-[var(--surface-2)]">
                      <div className="h-full rounded-full" style={{ width: `${t.score}%`, background: `var(--sev-${tone})` }} />
                    </div>
                    <span className="w-7 text-right text-sm font-semibold">{t.score}</span>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}

function EmptyState() {
  return (
    <div className="grid place-items-center gap-3 py-10 text-center">
      <ShieldCheck size={36} className="text-[var(--muted)]" />
      <p className="text-sm text-[var(--muted)]">No scans yet. Run your first security scan.</p>
      <Link href="/app/scan/new" className="btn-primary">
        Start a scan
      </Link>
    </div>
  );
}
