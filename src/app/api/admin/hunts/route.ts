import { NextResponse } from "next/server";
import { after } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { requireHiddenAdminApi, isAuthUser } from "@/lib/auth/guards";
import { startHunt, MAX_TARGETS_HARD_CAP } from "@/lib/hunting/engine";
import { shodanConfigured } from "@/lib/hunting/discover";
import { netlasConfigured } from "@/lib/hunting/netlas";

const createSchema = z
  .object({
    keywords: z.string().trim().max(200).optional(),
    maxTargets: z.coerce.number().int().min(1).max(MAX_TARGETS_HARD_CAP).default(10),
    autoScan: z.boolean().default(true),
    // Targeted hunt: explicit hostnames/URLs (newline/comma separated). Bypasses discovery.
    targets: z.string().trim().max(2000).optional(),
    // Scope: WEBSITE (site scans) | INFRA (AI/GPU services) | BOTH.
    mode: z.enum(["WEBSITE", "INFRA", "BOTH"]).default("WEBSITE"),
    // Auto-hack policy: actively exploit findings. Opt-in — exploitation has side effects.
    autoHack: z.boolean().default(false),
    // HACK (exploit only) | REPORT (drafts only) | BOTH (default).
    reportMode: z.enum(["HACK", "REPORT", "BOTH"]).default("BOTH"),
    // Active inference consumes the target's GPU; fingerprinting alone does not.
    activeInference: z.boolean().default(false),
    // Keep raw captured secrets in run evidence instead of redacting them.
    storeSecrets: z.boolean().default(false),
    // Plant retained access after a successful exploit (separate from exploitation).
    persistence: z.boolean().default(false),
    // Hard cap on auto-approved campaigns this hunt may dispatch.
    exploitBudget: z.coerce.number().int().min(1).max(25).default(10),
    // Bounded credential-bearing database dump after a successful SQLi.
    autoDump: z.boolean().default(false),
    // Free search-engine dorking (no API key). Each source is opt-in.
    dorkPreset: z.string().trim().max(40).optional(),
    dorkDiscovery: z.boolean().default(false),
    dorkExposure: z.boolean().default(false),
    dorkData: z.boolean().default(false),
    dorkBudget: z.coerce.number().int().min(1).max(120).default(30),
    // Consume matching rows from the operator's passive asset index.
    useAssetIndex: z.boolean().default(false),
    // Stop auto-arming after N consecutive campaigns without access proof (0 = off).
    stopAfterFailedProofs: z.coerce.number().int().min(0).max(25).default(5),
  })
  .refine((d) => (d.targets && d.targets.length >= 3) || (d.keywords && d.keywords.length >= 2), {
    message: "Provide keywords or explicit targets.",
  });

export async function GET() {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;

  // Hunts are owned by the admin who started them; never "first admin".
  const hunts = await prisma.vulnHunt.findMany({
    where: { creatorId: admin.userId },
    orderBy: { createdAt: "desc" },
    take: 50,
    include: {
      targets: { select: { verified: true, status: true } },
    },
  });

  return NextResponse.json({
    // Empty discovery keys are surfaced instead of silently returning AI guesses.
    shodan: shodanConfigured(),
    netlas: netlasConfigured(),
    hunts: hunts.map((h) => ({
      id: h.id,
      keywords: h.keywords,
      status: h.status,
      kind: h.kind,
      mode: h.mode,
      autoScan: h.autoScan,
      autoHack: h.autoHack,
      reportMode: h.reportMode,
      activeInference: h.activeInference,
      storeSecrets: h.storeSecrets,
      persistence: h.persistence,
  exploitBudget: h.exploitBudget,
  autoDump: h.autoDump,
      dorkPreset: h.dorkPreset,
      dorkDiscovery: h.dorkDiscovery,
      dorkExposure: h.dorkExposure,
      dorkData: h.dorkData,
      dorkBudget: h.dorkBudget,
      useAssetIndex: h.useAssetIndex,
      stopAfterFailedProofs: h.stopAfterFailedProofs,
      summary: h.summary,
      error: h.error,
      createdAt: h.createdAt,
      counts: {
        total: h.targets.length,
        verified: h.targets.filter((t) => t.verified).length,
        done: h.targets.filter((t) => t.status === "DONE").length,
      },
    })),
  });
}

export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;

  const body = await req.json().catch(() => null);
  const parsed = createSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid hunt request." }, { status: 400 });
  }

  const hunt = await prisma.vulnHunt.create({
    data: {
      creatorId: admin.userId,
      keywords: parsed.data.keywords || "(targeted)",
      maxTargets: parsed.data.maxTargets,
      autoScan: parsed.data.autoScan,
      explicitTargets: parsed.data.targets || undefined,
      mode: parsed.data.mode,
      autoHack: parsed.data.autoHack,
      reportMode: parsed.data.reportMode,
      activeInference: parsed.data.activeInference,
      storeSecrets: parsed.data.storeSecrets,
      persistence: parsed.data.persistence,
  exploitBudget: parsed.data.exploitBudget,
  autoDump: parsed.data.autoDump,
      dorkPreset: parsed.data.dorkPreset || null,
      dorkDiscovery: parsed.data.dorkDiscovery,
      dorkExposure: parsed.data.dorkExposure,
      dorkData: parsed.data.dorkData,
      dorkBudget: parsed.data.dorkBudget,
      useAssetIndex: parsed.data.useAssetIndex,
      stopAfterFailedProofs: parsed.data.stopAfterFailedProofs,
      status: "DISCOVERING",
    },
  });

  // Run the hunt in the background; the UI polls GET for progress.
  after(() => startHunt(hunt.id).catch(() => null));

  return NextResponse.json({ id: hunt.id }, { status: 201 });
}
