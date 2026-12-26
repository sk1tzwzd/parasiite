import { prisma } from "@/lib/db";
import { refreshEvidenceSources } from "./evidence";
import { generateArticleBatch } from "./generator";
import { countGeneratedToday, publishNextReviewed } from "./publish";
import { collectPublicQuestions } from "./question-sources";
import { ingestQuestionCandidates, topQuestionCandidates } from "./questions";
import { researchNextTime } from "./schedule";
import { isWithinPublishWindow, nextPublishSlot } from "./time";

const TICK_MS = 60_000;
const LEASE_MS = 15 * 60_000;

async function startRun(creatorId: string, scheduleId: string | null, kind: string) {
  return prisma.seoRun.create({
    data: {
      creatorId,
      scheduleId,
      kind,
      status: "RUNNING",
      leaseUntil: new Date(Date.now() + LEASE_MS),
    },
  });
}

async function finishRun(
  runId: string,
  status: "DONE" | "ERROR" | "SKIPPED",
  metrics: Record<string, unknown>,
  error?: string
) {
  await prisma.seoRun.update({
    where: { id: runId },
    data: {
      status,
      metricsJson: JSON.stringify(metrics).slice(0, 8_000),
      error: error?.slice(0, 2_000),
      finishedAt: new Date(),
    },
  }).catch(() => null);
}

export async function collectEditorialQuestions(
  creatorId: string,
  options: { sourceQueryCap?: number; manual?: boolean } = {}
): Promise<{ created: number; updated: number; skipped: number; errors: string[] }> {
  if (options.sourceQueryCap === 0 && options.manual !== true) {
    return { created: 0, updated: 0, skipped: 0, errors: [] };
  }
  const run = await startRun(creatorId, null, "COLLECT");
  try {
    const collected = await collectPublicQuestions({ maxPerSource: 20 });
    const ingested = await ingestQuestionCandidates(creatorId, collected.candidates);
    const errors = [...collected.errors];
    await finishRun(run.id, errors.length && ingested.created === 0 ? "ERROR" : "DONE", {
      candidates: collected.candidates.length,
      ...ingested,
      providerErrors: errors,
    }, errors.join("; "));
    return { ...ingested, errors };
  } catch (error) {
    await finishRun(run.id, "ERROR", {}, (error as Error).message);
    throw error;
  }
}

export async function refreshEditorialEvidence(
  creatorId: string,
  question?: string,
  max = 3
): Promise<{ fetched: number; failed: number }> {
  const run = await startRun(creatorId, null, "EVIDENCE");
  try {
    const result = await refreshEvidenceSources({ question, max });
    await finishRun(run.id, result.fetched > 0 ? "DONE" : "ERROR", result, result.fetched === 0 ? "No evidence source fetched." : undefined);
    return result;
  } catch (error) {
    await finishRun(run.id, "ERROR", {}, (error as Error).message);
    throw error;
  }
}

export async function runResearchCycle(schedule: {
  id: string;
  userId: string;
  dailyCandidateCap: number;
  aiDailyCallCap: number;
  sourceQueryCap: number;
  timezone: string;
}, now = new Date()): Promise<{ generated: number; errors: string[] }> {
  const errors: string[] = [];
  let generated = 0;
  const run = await startRun(schedule.userId, schedule.id, "GENERATE");
  try {
    if (schedule.sourceQueryCap > 0) {
      try {
        const collected = await collectEditorialQuestions(schedule.userId, {
          sourceQueryCap: schedule.sourceQueryCap,
        });
        errors.push(...collected.errors);
      } catch (error) {
        errors.push(`Question collection: ${(error as Error).message}`);
      }
    }

    const questions = await topQuestionCandidates(schedule.userId, 1);
    if (questions[0]) {
      try {
        await refreshEditorialEvidence(schedule.userId, questions[0].text, Math.min(3, schedule.sourceQueryCap || 2));
      } catch (error) {
        errors.push(`Evidence refresh: ${(error as Error).message}`);
      }
    }

    const alreadyGenerated = await countGeneratedToday(schedule.userId, schedule.timezone, now);
    const remaining = Math.max(
      0,
      Math.min(3, schedule.dailyCandidateCap - alreadyGenerated, schedule.aiDailyCallCap - alreadyGenerated)
    );
    if (remaining > 0) {
      const result = await generateArticleBatch(schedule.userId, { max: remaining });
      generated = result.generated.length;
      errors.push(...result.errors);
    }

    await finishRun(run.id, errors.length && generated === 0 ? "ERROR" : "DONE", {
      generated,
      errors,
    }, errors.join("; "));
    return { generated, errors };
  } catch (error) {
    await finishRun(run.id, "ERROR", {}, (error as Error).message);
    throw error;
  }
}

export async function runPublishCycle(
  schedule: {
    id: string;
    userId: string;
    timezone: string;
    dailyPublishCap: number;
    publishWindowStartHour: number;
    publishWindowEndHour: number;
  },
  now = new Date()
): Promise<{ published: number; errors: string[] }> {
  if (!isWithinPublishWindow(now, schedule.timezone, schedule.publishWindowStartHour, schedule.publishWindowEndHour)) {
    return { published: 0, errors: [] };
  }
  const run = await startRun(schedule.userId, schedule.id, "PUBLISH");
  try {
    const result = await publishNextReviewed(schedule.userId, {
      timezone: schedule.timezone,
      dailyCap: schedule.dailyPublishCap,
      now,
    });
    await finishRun(run.id, result.errors.length && result.published.length === 0 ? "ERROR" : "DONE", {
      published: result.published,
      errors: result.errors,
    }, result.errors.join("; "));
    return { published: result.published.length, errors: result.errors };
  } catch (error) {
    await finishRun(run.id, "ERROR", {}, (error as Error).message);
    throw error;
  }
}

/** Atomically claim due schedules before launching process-bound work. */
export async function runDueSeoAutomation(now = new Date()): Promise<{ research: number; publish: number }> {
  const due = await prisma.seoSchedule.findMany({
    where: {
      enabled: true,
      OR: [
        { nextResearchAt: null },
        { nextResearchAt: { lte: now } },
        { nextPublishAt: null },
        { nextPublishAt: { lte: now } },
      ],
    },
    take: 5,
  });
  let research = 0;
  let publish = 0;
  for (const schedule of due) {
    if (!schedule.nextResearchAt || schedule.nextResearchAt <= now) {
      const claimed = await prisma.seoSchedule.updateMany({
        where: {
          id: schedule.id,
          enabled: true,
          OR: [{ nextResearchAt: null }, { nextResearchAt: { lte: now } }],
        },
        data: { nextResearchAt: researchNextTime(schedule, now) },
      });
      if (claimed.count === 1) {
        research += 1;
        void runResearchCycle(schedule, now)
          .then(async (result) => {
            await prisma.seoSchedule.update({
              where: { id: schedule.id },
              data: {
                lastResearchAt: now,
                lastError: result.errors.length ? result.errors.join("; ").slice(0, 2_000) : null,
                nextResearchAt: researchNextTime(schedule, new Date()),
              },
            }).catch(() => null);
          })
          .catch(async (error) => {
            await prisma.seoSchedule.update({
              where: { id: schedule.id },
              data: {
                lastError: (error as Error).message.slice(0, 2_000),
                nextResearchAt: new Date(Date.now() + 60 * 60_000),
              },
            }).catch(() => null);
          });
      }
    }

    if (!schedule.nextPublishAt || schedule.nextPublishAt <= now) {
      const claimed = await prisma.seoSchedule.updateMany({
        where: {
          id: schedule.id,
          enabled: true,
          OR: [{ nextPublishAt: null }, { nextPublishAt: { lte: now } }],
        },
        data: {
          nextPublishAt: nextPublishSlot(
            now,
            schedule.timezone,
            schedule.publishWindowStartHour,
            schedule.publishWindowEndHour
          ),
        },
      });
      if (claimed.count === 1) {
        publish += 1;
        void runPublishCycle(schedule, now)
          .then(async (result) => {
            if (result.published > 0) {
              await prisma.seoSchedule.update({
                where: { id: schedule.id },
                data: { lastPublishAt: now, lastError: null },
              }).catch(() => null);
            }
          })
          .catch(async (error) => {
            await prisma.seoSchedule.update({
              where: { id: schedule.id },
              data: { lastError: (error as Error).message.slice(0, 2_000) },
            }).catch(() => null);
          });
      }
    }
  }
  return { research, publish };
}

export async function recoverInterruptedSeoRuns(now = new Date()): Promise<number> {
  const result = await prisma.seoRun.updateMany({
    where: { status: "RUNNING", leaseUntil: { lte: now } },
    data: {
      status: "ERROR",
      error: "Interrupted before the run completed. No automatic replay.",
      finishedAt: now,
    },
  });
  return result.count;
}

export function startSeoAutomation(): void {
  if (process.env.SEO_CONTENT_ENABLED === "0") {
    console.log("[seo] content automation disabled by SEO_CONTENT_ENABLED=0");
    return;
  }
  const scope = globalThis as { __parasiiteSeoAutomation?: boolean };
  if (scope.__parasiiteSeoAutomation) return;
  scope.__parasiiteSeoAutomation = true;
  const tick = () => {
    void runDueSeoAutomation()
      .then((result) => {
        if (result.research || result.publish) {
          console.log(`[seo] claimed research=${result.research} publish=${result.publish}`);
        }
      })
      .catch((error) => console.error("[seo] scheduler tick failed:", (error as Error).message));
  };
  setTimeout(tick, 12_000);
  const timer = setInterval(tick, TICK_MS);
  timer.unref?.();
  console.log("[seo] research and publishing worker started");
}
