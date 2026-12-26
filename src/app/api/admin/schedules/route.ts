import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { computeNextRun } from "@/lib/hunting/schedules";

const base = {
  label: z.string().trim().min(2).max(60),
  keywords: z.string().trim().max(200).optional(),
  targets: z.string().trim().max(2000).optional(),
  dorkPreset: z.string().trim().max(40).optional(),
  mode: z.enum(["WEBSITE", "INFRA", "BOTH"]).default("BOTH"),
  autoScan: z.boolean().default(true),
  autoHack: z.boolean().default(true),
  persistence: z.boolean().default(false),
  autoDump: z.boolean().default(true),
  reportMode: z.enum(["HACK", "REPORT", "BOTH"]).default("HACK"),
  maxTargets: z.coerce.number().int().min(1).max(20).default(5),
  exploitBudget: z.coerce.number().int().min(1).max(25).default(4),
  useAssetIndex: z.boolean().default(false),
  stopAfterFailedProofs: z.coerce.number().int().min(0).max(25).default(5),
  intervalMinutes: z.coerce.number().int().min(60).max(1440).default(360),
  dailyRunCap: z.coerce.number().int().min(1).max(24).default(4),
  dailyCredentialTarget: z.coerce.number().int().min(0).max(1000).default(0),
  dailyDumpTarget: z.coerce.number().int().min(0).max(100).default(0),
  enabled: z.boolean().default(true),
};

const createSchema = z.object(base).refine(
  (d) => (d.targets && d.targets.length >= 3) || (d.keywords && d.keywords.length >= 2) || !!d.dorkPreset,
  { message: "Provide keywords, explicit targets or a dork preset." }
);

const patchSchema = z.object({
  id: z.string().min(1).max(64),
  enabled: z.boolean().optional(),
  intervalMinutes: z.coerce.number().int().min(60).max(1440).optional(),
  dailyRunCap: z.coerce.number().int().min(1).max(24).optional(),
  dailyCredentialTarget: z.coerce.number().int().min(0).max(1000).optional(),
  dailyDumpTarget: z.coerce.number().int().min(0).max(100).optional(),
  exploitBudget: z.coerce.number().int().min(1).max(25).optional(),
  autoHack: z.boolean().optional(),
  persistence: z.boolean().optional(),
  autoDump: z.boolean().optional(),
  useAssetIndex: z.boolean().optional(),
  stopAfterFailedProofs: z.coerce.number().int().min(0).max(25).optional(),
});

function view(s: {
  id: string; label: string; keywords: string | null; targets: string | null; dorkPreset: string | null;
  mode: string; autoHack: boolean; persistence: boolean; autoDump: boolean; exploitBudget: number;
  useAssetIndex: boolean; stopAfterFailedProofs: number;
  intervalMinutes: number; dailyRunCap: number; enabled: boolean;
  dailyCredentialTarget: number; dailyDumpTarget: number; stopReason: string | null;
  lastRunAt: Date | null; nextRunAt: Date | null; lastHuntId: string | null; createdAt: Date;
}) {
  return {
    id: s.id, label: s.label, keywords: s.keywords, targets: s.targets, dorkPreset: s.dorkPreset,
    mode: s.mode, autoHack: s.autoHack, persistence: s.persistence, autoDump: s.autoDump,
    exploitBudget: s.exploitBudget, useAssetIndex: s.useAssetIndex,
    stopAfterFailedProofs: s.stopAfterFailedProofs, intervalMinutes: s.intervalMinutes,
    dailyRunCap: s.dailyRunCap,
    dailyCredentialTarget: s.dailyCredentialTarget, dailyDumpTarget: s.dailyDumpTarget,
    stopReason: s.stopReason,
    enabled: s.enabled, lastRunAt: s.lastRunAt, nextRunAt: s.nextRunAt, lastHuntId: s.lastHuntId,
    createdAt: s.createdAt,
  };
}

export async function GET() {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const schedules = await prisma.huntSchedule.findMany({
    where: { userId: admin.userId },
    orderBy: { createdAt: "desc" },
    take: 50,
  });
  return NextResponse.json({ schedules: schedules.map(view) });
}

export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = createSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid schedule." }, { status: 400 });
  const data = parsed.data;
  const now = new Date();
  const schedule = await prisma.huntSchedule.create({
    data: {
      userId: admin.userId,
      label: data.label,
      keywords: data.keywords || null,
      targets: data.targets || null,
      dorkPreset: data.dorkPreset || null,
      mode: data.mode,
      autoScan: data.autoScan,
      autoHack: data.autoHack,
      persistence: data.persistence,
      autoDump: data.autoDump,
      reportMode: data.reportMode,
      maxTargets: data.maxTargets,
      exploitBudget: data.exploitBudget,
      useAssetIndex: data.useAssetIndex,
      stopAfterFailedProofs: data.stopAfterFailedProofs,
      intervalMinutes: data.intervalMinutes,
      dailyRunCap: data.dailyRunCap,
      dailyCredentialTarget: data.dailyCredentialTarget,
      dailyDumpTarget: data.dailyDumpTarget,
      enabled: data.enabled,
      nextRunAt: data.enabled ? computeNextRun(now, data.intervalMinutes) : null,
    },
  });
  return NextResponse.json({ schedule: view(schedule) }, { status: 201 });
}

export async function PATCH(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = patchSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "Invalid schedule update." }, { status: 400 });
  const existing = await prisma.huntSchedule.findFirst({ where: { id: parsed.data.id, userId: admin.userId } });
  if (!existing) return NextResponse.json({ error: "Schedule not found." }, { status: 404 });

  const now = new Date();
  const interval = parsed.data.intervalMinutes ?? existing.intervalMinutes;
  const enabled = parsed.data.enabled ?? existing.enabled;
  // Re-arm the timer when enabling or changing cadence.
  const nextRunAt = enabled
    ? parsed.data.enabled === true || parsed.data.intervalMinutes !== undefined
      ? computeNextRun(now, interval)
      : existing.nextRunAt
    : null;

  const updated = await prisma.huntSchedule.update({
    where: { id: existing.id },
    data: {
      ...(parsed.data.enabled !== undefined ? { enabled: parsed.data.enabled } : {}),
      ...(parsed.data.intervalMinutes !== undefined ? { intervalMinutes: parsed.data.intervalMinutes } : {}),
      ...(parsed.data.dailyRunCap !== undefined ? { dailyRunCap: parsed.data.dailyRunCap } : {}),
      ...(parsed.data.dailyCredentialTarget !== undefined ? { dailyCredentialTarget: parsed.data.dailyCredentialTarget } : {}),
      ...(parsed.data.dailyDumpTarget !== undefined ? { dailyDumpTarget: parsed.data.dailyDumpTarget } : {}),
      ...(parsed.data.enabled === true ? { stopReason: null } : {}),
      ...(parsed.data.exploitBudget !== undefined ? { exploitBudget: parsed.data.exploitBudget } : {}),
      ...(parsed.data.useAssetIndex !== undefined ? { useAssetIndex: parsed.data.useAssetIndex } : {}),
      ...(parsed.data.stopAfterFailedProofs !== undefined
        ? { stopAfterFailedProofs: parsed.data.stopAfterFailedProofs }
        : {}),
      ...(parsed.data.autoHack !== undefined ? { autoHack: parsed.data.autoHack } : {}),
      ...(parsed.data.persistence !== undefined ? { persistence: parsed.data.persistence } : {}),
      ...(parsed.data.autoDump !== undefined ? { autoDump: parsed.data.autoDump } : {}),
      nextRunAt,
    },
  });
  return NextResponse.json({ schedule: view(updated) });
}

export async function DELETE(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const id = new URL(req.url).searchParams.get("id");
  if (!id) return NextResponse.json({ error: "Provide a schedule id." }, { status: 400 });
  const existing = await prisma.huntSchedule.findFirst({ where: { id, userId: admin.userId }, select: { id: true } });
  if (!existing) return NextResponse.json({ error: "Schedule not found." }, { status: 404 });
  await prisma.huntSchedule.delete({ where: { id } });
  return NextResponse.json({ ok: true });
}
