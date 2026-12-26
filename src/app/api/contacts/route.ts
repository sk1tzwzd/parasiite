import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi, requireUserApi } from "@/lib/auth/guards";

/**
 * Contact hunts: list scraped/extracted contacts and start CONTACT hunts
 * (delegated to the hunts API shape — POST creates a VulnHunt kind=CONTACT).
 */

const startSchema = z
  .object({
    keywords: z.string().trim().max(200).optional(),
    targets: z.string().trim().max(2000).optional(),
    maxTargets: z.coerce.number().int().min(1).max(25).default(10),
    mode: z.enum(["WEBSITE", "INFRA", "BOTH"]).default("WEBSITE"),
    dorkPreset: z.string().trim().max(40).optional(),
    dorkDiscovery: z.boolean().default(false),
    dorkExposure: z.boolean().default(false),
    dorkData: z.boolean().default(false),
    dorkBudget: z.coerce.number().int().min(1).max(120).default(30),
    autoHack: z.boolean().default(false),
    autoDump: z.boolean().default(false),
    storeSecrets: z.boolean().default(false),
    exploitBudget: z.coerce.number().int().min(1).max(25).default(10),
    reportMode: z.enum(["HACK", "REPORT", "BOTH"]).default("BOTH"),
    stopAfterFailedProofs: z.coerce.number().int().min(0).max(25).default(5),
  })
  .refine((d) => (d.targets && d.targets.length >= 3) || (d.keywords && d.keywords.length >= 2), {
    message: "Provide keywords or explicit targets.",
  });

export async function GET(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const url = new URL(req.url);
  const q = url.searchParams.get("q")?.trim().toLowerCase() ?? "";
  const source = url.searchParams.get("source") ?? ""; // SCRAPED | EXTRACTED
  const huntId = url.searchParams.get("huntId") ?? "";
  const take = Math.min(Number(url.searchParams.get("take") ?? 500) || 500, 2000);

  const leads = await prisma.contactLead.findMany({
    where: {
      userId: user.userId,
      ...(huntId ? { huntId } : {}),
      ...(source ? { source } : {}),
      ...(q
        ? {
            OR: [
              { orgName: { contains: q } },
              { value: { contains: q } },
              { niche: { contains: q } },
              { personName: { contains: q } },
            ],
          }
        : {}),
    },
    orderBy: { createdAt: "desc" },
    take,
    include: { hunt: { select: { keywords: true, status: true, createdAt: true } } },
  });

  const counts = await prisma.contactLead.groupBy({
    by: ["source", "contactType"],
    where: { userId: user.userId },
    _count: { _all: true },
  });

  return NextResponse.json({ leads, counts });
}

export async function POST(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;

  const body = await req.json().catch(() => null);
  const parsed = startSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request." }, { status: 400 });
  }

  const hunt = await prisma.vulnHunt.create({
    data: {
      creatorId: user.userId,
      keywords: parsed.data.keywords || "(targeted)",
      maxTargets: parsed.data.maxTargets,
      autoScan: true,
      explicitTargets: parsed.data.targets || null,
      kind: "CONTACT",
      mode: parsed.data.mode,
      autoHack: parsed.data.autoHack,
      autoDump: parsed.data.autoDump,
      storeSecrets: parsed.data.storeSecrets,
      exploitBudget: parsed.data.exploitBudget,
      reportMode: parsed.data.reportMode,
      dorkPreset: parsed.data.dorkPreset || null,
      dorkDiscovery: parsed.data.dorkDiscovery,
      dorkExposure: parsed.data.dorkExposure,
      dorkData: parsed.data.dorkData,
      dorkBudget: parsed.data.dorkBudget,
      stopAfterFailedProofs: parsed.data.stopAfterFailedProofs,
      status: "DISCOVERING",
    },
  });

  const { startHunt } = await import("@/lib/hunting/engine");
  const { after } = await import("next/server");
  after(() => startHunt(hunt.id).catch(() => null));

  return NextResponse.json({ id: hunt.id }, { status: 201 });
}
