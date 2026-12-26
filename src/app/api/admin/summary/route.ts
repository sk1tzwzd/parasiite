import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { credentialValue } from "@/lib/loot/credentials";
import { dumpDiskUsage } from "@/lib/exploits/db-dump";

export const dynamic = "force-dynamic";

const ACTIVE_HUNT = ["DISCOVERING", "SCANNING", "EXPLOITING"];

export async function GET(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const hours = Math.max(1, Math.min(Number(new URL(req.url).searchParams.get("hours") ?? 24) || 24, 168));
  const since = new Date(Date.now() - hours * 60 * 60_000);
  const userId = maybe.userId;

  const [credentialRows, dumps, campaigns, runs, findings, schedules, walletSecrets, hunts, disk] = await Promise.all([
    prisma.lootCredential.findMany({
      where: { userId, firstSeenAt: { gte: since } },
      orderBy: { lastSeenAt: "desc" },
      take: 1_000,
      select: { id: true, kind: true, login: true, provider: true, masked: true, validationStatus: true, sourceUrl: true },
    }),
    prisma.sqlDump.findMany({
      where: { userId, createdAt: { gte: since } },
      orderBy: { createdAt: "desc" },
      take: 200,
      select: { id: true, kind: true, status: true, bytes: true, totalRows: true, credentialRows: true, target: true, createdAt: true },
    }),
    prisma.exploitCampaign.findMany({
      where: { creatorId: userId, createdAt: { gte: since } },
      orderBy: { createdAt: "desc" },
      take: 200,
      select: { id: true, connector: true, target: true, status: true, error: true, createdAt: true },
    }),
    prisma.exploitRun.findMany({
      where: { userId, createdAt: { gte: since } },
      orderBy: { createdAt: "desc" },
      take: 500,
      select: { id: true, success: true, outcome: true, kind: true, target: true, createdAt: true },
    }),
    prisma.finding.findMany({
      where: { scan: { target: { userId } }, createdAt: { gte: since } },
      select: { severity: true },
      take: 5_000,
    }),
    prisma.huntSchedule.findMany({
      where: { userId },
      take: 100,
      select: { id: true, label: true, enabled: true, stopReason: true, nextRunAt: true, lastRunAt: true },
    }),
    prisma.harvestedSecret.findMany({
      where: { userId, balance: { not: null } },
      orderBy: { balanceCheckedAt: "desc" },
      take: 500,
      select: { id: true, provider: true, address: true, balance: true, sourceUrl: true },
    }),
    prisma.vulnHunt.findMany({
      where: { creatorId: userId, createdAt: { gte: since } },
      select: { status: true },
      take: 1_000,
    }),
    dumpDiskUsage(),
  ]);

  const credentialValueTotal = credentialRows.reduce((sum, row) => sum + credentialValue(row.kind, row.validationStatus), 0);
  const byKind: Record<string, number> = {};
  for (const row of credentialRows) byKind[row.kind] = (byKind[row.kind] ?? 0) + 1;
  const topCredentials = credentialRows
    .map((row) => ({ ...row, value: credentialValue(row.kind, row.validationStatus) }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 10);

  const dumpByKind: Record<string, number> = {};
  for (const dump of dumps) dumpByKind[dump.kind] = (dumpByKind[dump.kind] ?? 0) + 1;
  const dumpBytes = dumps.reduce((sum, dump) => sum + dump.bytes, 0);
  const dumpCredentials = dumps.reduce((sum, dump) => sum + dump.credentialRows, 0);

  const campaignFailures = campaigns
    .filter((campaign) => ["ERROR", "RECONCILE_REQUIRED", "EXPIRED"].includes(campaign.status))
    .slice(0, 10);
  const runsSucceeded = runs.filter((run) => run.success).length;
  const runsFailed = runs.length - runsSucceeded;

  const findingsBySeverity: Record<string, number> = {};
  for (const finding of findings) findingsBySeverity[finding.severity] = (findingsBySeverity[finding.severity] ?? 0) + 1;

  const walletTotal = walletSecrets.reduce((sum, secret) => sum + (Number(secret.balance) || 0), 0);
  const activeHunts = hunts.filter((hunt) => ACTIVE_HUNT.includes(hunt.status)).length;
  const errorHunts = hunts.filter((hunt) => hunt.status === "ERROR").length;

  return NextResponse.json({
    periodHours: hours,
    since: since.toISOString(),
    credentials: {
      new: credentialRows.length,
      active: credentialRows.filter((row) => row.validationStatus === "ACTIVE").length,
      value: credentialValueTotal,
      byKind,
      top: topCredentials,
    },
    dumps: { count: dumps.length, bytes: dumpBytes, credentialRows: dumpCredentials, byKind, recent: dumps.slice(0, 10) },
    runs: { total: runs.length, succeeded: runsSucceeded, failed: runsFailed },
    campaigns: { total: campaigns.length, failures: campaignFailures },
    findings: { total: findings.length, bySeverity: findingsBySeverity },
    wallets: {
      withBalance: walletSecrets.length,
      totalEth: Math.round(walletTotal * 1e8) / 1e8,
      top: walletSecrets.slice(0, 10).map((secret) => ({ provider: secret.provider, address: secret.address, balance: secret.balance, source: secret.sourceUrl })),
    },
    schedules: {
      active: schedules.filter((schedule) => schedule.enabled).length,
      stopped: schedules.filter((schedule) => schedule.stopReason).slice(0, 10).map((schedule) => ({ label: schedule.label, reason: schedule.stopReason, nextRunAt: schedule.nextRunAt })),
    },
    hunts: { active: activeHunts, errors: errorHunts },
    disk,
  });
}
