/**
 * Recurring auto-hunts.
 *
 * A due schedule starts the normal hunt engine (same caps: maxTargets,
 * exploitBudget, autoDump). One run per interval per schedule, hard-capped per
 * UTC day. Overlapping runs are skipped and retried after a short grace.
 * Host-level dedupe is handled by the hunt engine itself (verified hosts are
 * skipped for 24h), so repeated runs do not re-hit the same sites.
 */
import { prisma } from "../db";
import { startHunt } from "./engine";

const TICK_MS = 60_000;
const OVERLAP_GRACE_MS = 10 * 60_000;

const ACTIVE_HUNT_STATUSES = ["DISCOVERING", "SCANNING", "EXPLOITING"] as const;

export function computeNextRun(from: Date, intervalMinutes: number): Date {
  const minutes = Math.max(60, Math.min(Math.round(intervalMinutes), 1440));
  return new Date(from.getTime() + minutes * 60_000);
}

/** True when today's indexed value meets or exceeds a configured target. */
export function dailyTargetReached(input: {
  credentialsNew: number;
  dumpsNew: number;
  credentialTarget: number;
  dumpTarget: number;
}): boolean {
  if (input.credentialTarget > 0 && input.credentialsNew >= input.credentialTarget) return true;
  if (input.dumpTarget > 0 && input.dumpsNew >= input.dumpTarget) return true;
  return false;
}

export async function runDueSchedules(now = new Date()): Promise<number> {
  // Global kill-switch: set PARASIITE_HUNT_PAUSED=1 (and restart) to freeze all auto-hunts.
  if (process.env.PARASIITE_HUNT_PAUSED === "1") return 0;
  const due = await prisma.huntSchedule.findMany({
    where: { enabled: true, OR: [{ nextRunAt: null }, { nextRunAt: { lte: now } }] },
    orderBy: { nextRunAt: "asc" },
    take: 10,
  });

  let started = 0;
  for (const schedule of due) {
    try {
      // Never overlap two runs of the same schedule.
      const active = await prisma.vulnHunt.findFirst({
        where: { scheduleId: schedule.id, status: { in: [...ACTIVE_HUNT_STATUSES] } },
        select: { id: true },
      });
      if (active) {
        await prisma.huntSchedule.update({
          where: { id: schedule.id },
          data: { nextRunAt: new Date(now.getTime() + OVERLAP_GRACE_MS) },
        });
        continue;
      }

      // Daily cap and value targets (UTC day). When reached, next attempt is tomorrow.
      const dayStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
      const today = await prisma.vulnHunt.count({
        where: { scheduleId: schedule.id, createdAt: { gte: dayStart } },
      });
      const next = computeNextRun(now, schedule.intervalMinutes);
      const todayHunts = await prisma.vulnHunt.findMany({
        where: { scheduleId: schedule.id, createdAt: { gte: dayStart } },
        select: { credentialsNew: true, dumpsNew: true },
      });
      const credentialsNew = todayHunts.reduce((sum, hunt) => sum + hunt.credentialsNew, 0);
      const dumpsNew = todayHunts.reduce((sum, hunt) => sum + hunt.dumpsNew, 0);
      if (dailyTargetReached({
        credentialsNew,
        dumpsNew,
        credentialTarget: schedule.dailyCredentialTarget,
        dumpTarget: schedule.dailyDumpTarget,
      })) {
        await prisma.huntSchedule.update({
          where: { id: schedule.id },
          data: {
            nextRunAt: new Date(dayStart.getTime() + 24 * 60 * 60_000),
            stopReason: `daily value target reached (${credentialsNew} credential(s), ${dumpsNew} dump(s))`,
          },
        });
        continue;
      }
      if (today >= schedule.dailyRunCap) {
        await prisma.huntSchedule.update({
          where: { id: schedule.id },
          data: {
            nextRunAt: new Date(dayStart.getTime() + 24 * 60 * 60_000),
            stopReason: `daily run cap reached (${today}/${schedule.dailyRunCap})`,
          },
        });
        continue;
      }

      const hunt = await prisma.vulnHunt.create({
        data: {
          creatorId: schedule.userId,
          keywords: schedule.keywords?.trim() || "(targeted)",
          maxTargets: schedule.maxTargets,
          autoScan: schedule.autoScan,
          explicitTargets: schedule.targets?.trim() || undefined,
          mode: schedule.mode,
          autoHack: schedule.autoHack,
          reportMode: schedule.reportMode,
          persistence: schedule.persistence,
          autoDump: schedule.autoDump,
          // Scheduled hunts keep proven credentials/secrets with the loot
          // instead of redacting them out of the evidence.
          storeSecrets: true,
          exploitBudget: schedule.exploitBudget,
          useAssetIndex: schedule.useAssetIndex,
          stopAfterFailedProofs: schedule.stopAfterFailedProofs,
          dorkPreset: schedule.dorkPreset || null,
          // Dork discovery runs for any schedule with keywords or a preset:
          // the generic discovery templates work without a preset, and gating
          // on presets alone left keyword-only schedules blind when AI
          // discovery is unavailable.
          dorkDiscovery: Boolean(schedule.keywords?.trim() || schedule.dorkPreset),
          status: "DISCOVERING",
          scheduleId: schedule.id,
        },
        select: { id: true },
      });
      await prisma.huntSchedule.update({
        where: { id: schedule.id },
        data: { lastRunAt: now, nextRunAt: next, lastHuntId: hunt.id, stopReason: null },
      });
      void startHunt(hunt.id).catch(() => null);
      console.log(`[scheduler] started hunt ${hunt.id} for schedule ${schedule.id} (${schedule.label})`);
      started += 1;
    } catch (error) {
      console.error(`[scheduler] schedule ${schedule.id} failed:`, (error as Error).message);
    }
  }
  return started;
}

export function startScheduler(): void {
  const scope = globalThis as { __parasiiteScheduler?: boolean };
  if (scope.__parasiiteScheduler) return;
  scope.__parasiiteScheduler = true;
  const tick = () => {
    void runDueSchedules().catch((error) => console.error("[scheduler] tick failed:", (error as Error).message));
  };
  // Small boot delay so migrations/recovery settle first.
  setTimeout(tick, 8_000);
  const timer = setInterval(tick, TICK_MS);
  timer.unref?.();
  console.log("[scheduler] auto-hunt worker started");
}
