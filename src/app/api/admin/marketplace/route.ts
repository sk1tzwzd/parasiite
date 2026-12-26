import { NextResponse, after } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { requireHiddenAdminApi, isAuthUser } from "@/lib/auth/guards";
import { listCategories, harvestVendors } from "@/lib/hunting/marketplace";
import { startHunt } from "@/lib/hunting/engine";
import { resolvePublicHost } from "@/lib/scanners/net-probe";

export const dynamic = "force-dynamic";

const harvestSchema = z.object({
  category: z.coerce.number().int().min(1).max(5000),
  discoverSites: z.boolean().default(false),
  hunt: z.boolean().default(false),
  maxVendors: z.coerce.number().int().min(1).max(40).default(20),
});

export async function GET(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const url = new URL(req.url);
  if (url.searchParams.get("mode") === "categories") {
    return NextResponse.json({ categories: await listCategories() });
  }
  const leads = await prisma.contactLead.findMany({
    where: { userId: admin.userId, niche: { startsWith: "jvzoo" } },
    orderBy: { createdAt: "desc" },
    take: 500,
    select: { id: true, orgName: true, orgUrl: true, value: true, contactType: true, niche: true, createdAt: true },
  });
  return NextResponse.json({ leads });
}

export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const body = await req.json().catch(() => null);
  const parsed = harvestSchema.safeParse(body);
  if (!parsed.success) return NextResponse.json({ error: "Invalid request." }, { status: 400 });
  const { category, discoverSites, hunt, maxVendors } = parsed.data;

  after(async () => {
    try {
      const { vendors } = await harvestVendors(admin.userId, category, { discoverSites });
      if (!hunt) return;
      for (const v of vendors.slice(0, maxVendors)) {
        const host = v.website;
        if (!host) continue;
        try {
          await resolvePublicHost(host);
        } catch {
          continue;
        }
        const huntRow = await prisma.vulnHunt
          .create({
            data: {
              creatorId: admin.userId,
              keywords: v.name,
              explicitTargets: host,
              maxTargets: 1,
              autoScan: true,
              kind: "VULN",
              mode: "WEBSITE",
              dorkExposure: true,
              autoHack: false,
              reportMode: "BOTH",
              status: "DISCOVERING",
            },
          })
          .catch(() => null);
        if (huntRow) {
          void startHunt(huntRow.id).catch(() => null);
        }
      }
    } catch (e) {
      console.error("[marketplace] harvest failed:", (e as Error).message);
    }
  });

  return NextResponse.json({ accepted: true }, { status: 202 });
}
