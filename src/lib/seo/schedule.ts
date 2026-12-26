import { prisma } from "@/lib/db";
import { nextPublishSlot, nextResearchSlot } from "./time";
import type { ScheduleSettings } from "./types";

export const DEFAULT_SCHEDULE = {
  enabled: false,
  timezone: "UTC",
  researchIntervalMinutes: 720,
  dailyCandidateCap: 10,
  dailyPublishCap: 1,
  sourceQueryCap: 4,
  aiDailyCallCap: 20,
  publishWindowStartHour: 9,
  publishWindowEndHour: 18,
} as const;

export async function ensureSeoSchedule(userId: string) {
  return prisma.seoSchedule.upsert({
    where: { userId },
    create: { userId, ...DEFAULT_SCHEDULE },
    update: {},
  });
}

export async function updateSeoSchedule(
  userId: string,
  settings: ScheduleSettings,
  now = new Date()
) {
  const existing = await ensureSeoSchedule(userId);
  const nextResearchAt = settings.enabled
    ? existing.enabled && existing.nextResearchAt
      ? existing.nextResearchAt
      : new Date(now.getTime() + 60_000)
    : null;
  const nextPublishAt = settings.enabled
    ? nextPublishSlot(now, settings.timezone, settings.publishWindowStartHour, settings.publishWindowEndHour)
    : null;
  return prisma.seoSchedule.update({
    where: { id: existing.id },
    data: {
      ...settings,
      nextResearchAt,
      nextPublishAt,
      lastError: settings.enabled ? null : existing.lastError,
      stopReason: settings.enabled ? null : "Paused manually.",
    },
  });
}

export function researchNextTime(schedule: { researchIntervalMinutes: number }, now = new Date()): Date {
  return nextResearchSlot(now, schedule.researchIntervalMinutes);
}
