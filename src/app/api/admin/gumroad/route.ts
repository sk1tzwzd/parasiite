import { NextResponse, after } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { requireHiddenAdminApi, isAuthUser } from "@/lib/auth/guards";
import { harvestGumroadCategory } from "@/lib/hunting/gumroad";
import { startHunt } from "@/lib/hunting/engine";
import { resolvePublicHost } from "@/lib/scanners/net-probe";

export const dynamic = "force-dynamic";

const schema = z.object({
  category: z.string().trim().min(1).max(120),
  pages: z.coerce.number().int().min(1).max(3).default(1),
  hunt: z.boolean().default(false),
  extractSupport: z.boolean().default(false),
  maxVendors: z.coerce.number().int().min(1).max(40).default(20),
});

export async function GET() {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const leads = await prisma.contactLead.findMany({
    where: { userId: admin.userId, niche: { startsWith: "gumroad" } },
    orderBy: { createdAt: "desc" },
    take: 500,
    select: { id: true, orgName: true, orgUrl: true, personName: true, value: true, niche: true, createdAt: true },
  });
  return NextResponse.json({ leads });
}

export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const body = await req.json().catch(() => null);
  const parsed = schema.safeParse(body);
  if (!parsed.success) return NextResponse.json({ error: "Invalid request." }, { status: 400 });
  const { category, pages, hunt, extractSupport, maxVendors } = parsed.data;

  after(async () => {
    try {
      const { products, support } = await harvestGumroadCategory(admin.userId, category, pages, { extractSupport });
      console.log(`[gumroad] ${category}: ${products.length} products, ${support} support address(es)`);
      if (!hunt) return;
      const vendors = Array.from(new Set(products.map((p) => p.vendor))).slice(0, maxVendors);
      for (const vendor of vendors) {
        const host = vendor.replace(/^https?:\/\//, "").replace(/\/.*$/, "");
        if (!host) continue;
        try {
          await resolvePublicHost(host);
        } catch {
          continue;
        }
        const row = await prisma.vulnHunt
          .create({
            data: {
              creatorId: admin.userId,
              keywords: vendor,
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
        if (row) void startHunt(row.id).catch(() => null);
      }
    } catch (e) {
      console.error("[gumroad] harvest failed:", (e as Error).message);
    }
  });

  return NextResponse.json({ accepted: true }, { status: 202 });
}
