import { prisma } from "./db";
import { runScan, type RunScanInput } from "./scan-service";

// A finding is "the same" across scans when its severity + normalized title match.
function findingKey(f: { severity: string; title: string }): string {
  return `${f.severity}::${f.title.toLowerCase().replace(/\s+/g, " ").trim()}`;
}

export interface MonitorOutcome {
  targetId: string;
  targetName: string;
  scanId: string;
  status: string;
  newFindings: number;
  alertsCreated: number;
}

// Re-scan a single target and raise alerts for regressions vs the previous scan.
export async function monitorTarget(targetId: string): Promise<MonitorOutcome | null> {
  const target = await prisma.target.findUnique({ where: { id: targetId } });
  if (!target) return null;

  if (!target.scanConfig) {
    // Nothing to re-run (target was created before scan config was captured).
    await prisma.target.update({ where: { id: targetId }, data: { lastScannedAt: new Date() } });
    return null;
  }

  const config = JSON.parse(target.scanConfig) as RunScanInput;

  // Snapshot the most recent completed scan to diff against.
  const previous = await prisma.scan.findFirst({
    where: { targetId, status: "DONE" },
    orderBy: { createdAt: "desc" },
    include: { findings: { select: { severity: true, title: true } } },
  });
  const previousKeys = new Set((previous?.findings ?? []).map(findingKey));
  const previousRisk = previous?.riskScore ?? 0;

  const scanId = await runScan(targetId, config);
  const scan = await prisma.scan.findUnique({
    where: { id: scanId },
    include: { findings: { select: { severity: true, title: true, description: true, remediation: true } } },
  });

  await prisma.target.update({ where: { id: targetId }, data: { lastScannedAt: new Date() } });

  if (!scan) return null;

  const alerts: {
    targetId: string;
    scanId: string;
    severity: string;
    kind: string;
    title: string;
    message: string;
  }[] = [];

  if (scan.status === "ERROR") {
    alerts.push({
      targetId,
      scanId,
      severity: "HIGH",
      kind: "SCAN_FAILED",
      title: `Re-scan failed for ${target.name}`,
      message: scan.error ?? "The re-scan could not complete.",
    });
  } else {
    // New findings that were not present in the previous scan.
    const newOnes = scan.findings.filter((f) => !previousKeys.has(findingKey(f)));
    for (const f of newOnes) {
      alerts.push({
        targetId,
        scanId,
        severity: f.severity,
        kind: "NEW_FINDING",
        title: `New ${f.severity} issue on ${target.name}: ${f.title}`,
        message: `${f.description}${f.remediation ? `\n\nFix: ${f.remediation}` : ""}`,
      });
    }

    // Overall risk regression.
    if (scan.riskScore > previousRisk + 5) {
      alerts.push({
        targetId,
        scanId,
        severity: scan.riskScore >= 75 ? "CRITICAL" : "HIGH",
        kind: "RISK_INCREASE",
        title: `Risk increased for ${target.name}`,
        message: `Risk score rose from ${previousRisk} to ${scan.riskScore}/100 since the last re-scan.`,
      });
    }
  }

  if (alerts.length) {
    await prisma.alert.createMany({ data: alerts });
    const { notifyUserAlert } = await import("@/lib/notify");
    const { SITE_URL } = await import("@/lib/site");
    for (const a of alerts) {
      void notifyUserAlert({
        userId: target.userId,
        kind: a.kind,
        severity: a.severity,
        title: a.title,
        message: a.message.slice(0, 500),
        link: `${SITE_URL}/app/scans/${scanId}`,
      });
    }
  }

  return {
    targetId,
    targetName: target.name,
    scanId,
    status: scan.status,
    newFindings: scan.status === "ERROR" ? 0 : scan.findings.filter((f) => !previousKeys.has(findingKey(f))).length,
    alertsCreated: alerts.length,
  };
}

// ── Manual "Check for new alerts" runs ──────────────────────────────────────
// Nothing runs on a schedule. A run exists only while a user-triggered check is
// in flight; it lives in process memory (single-container deploy), like the
// rate limiter, so a restart simply forgets it.

export type ManualRun = {
  startedAt: number;
  total: number;
  done: number;
  alertsCreated: number;
  finishedAt: number | null;
  lastError?: string;
};

const manualRuns = new Map<string, ManualRun>();

export function getManualRun(userId: string): ManualRun | null {
  return manualRuns.get(userId) ?? null;
}

export function beginManualRun(userId: string, total: number): ManualRun {
  const run: ManualRun = { startedAt: Date.now(), total, done: 0, alertsCreated: 0, finishedAt: null };
  manualRuns.set(userId, run);
  return run;
}

/** Re-scan the given targets one at a time — deep web scans are heavy; never fan out. */
export async function executeManualRun(userId: string, targetIds: string[]): Promise<void> {
  const run = manualRuns.get(userId);
  if (!run) return;
  for (const id of targetIds) {
    try {
      const outcome = await monitorTarget(id);
      if (outcome) run.alertsCreated += outcome.alertsCreated;
    } catch (e) {
      run.lastError = (e as Error).message;
    }
    run.done += 1;
  }
  run.finishedAt = Date.now();
}
