import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { prisma } from "@/lib/db";
import {
  listAssets,
  parseAssetList,
  recordAssetCandidates,
  serviceLabel,
} from "@/lib/hunting/assets";
import { discoverDomainAssets } from "@/lib/hunting/passive";

const createSchema = z
  .object({
    action: z.enum(["discover", "seed"]),
    domain: z.string().trim().max(253).optional(),
    targets: z.string().trim().max(20_000).optional(),
    authorized: z.boolean().default(false),
    maxHosts: z.coerce.number().int().min(1).max(100).default(40),
  })
  .refine((d) => d.authorized, { message: "Confirm you are authorized to discover these assets." })
  .refine((d) => (d.action === "discover" ? !!d.domain : !!d.targets), {
    message: "Provide a domain or an asset list.",
  });

function sourceLabels(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw || "[]") as unknown;
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === "string") : [];
  } catch {
    return [];
  }
}

export async function GET(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;

  const url = new URL(req.url);
  const limit = Math.max(1, Math.min(Number(url.searchParams.get("limit")) || 100, 500));
  const service = url.searchParams.get("service")?.trim() || undefined;
  const status = url.searchParams.get("status")?.trim() || undefined;

  const assets = await listAssets(admin.userId, { limit, service, status });
  const total = await prisma.discoveredAsset.count({ where: { ownerId: admin.userId } });
  return NextResponse.json({
    total,
    assets: assets.map((asset) => ({
      id: asset.id,
      identityKey: asset.identityKey,
      hostname: asset.hostname,
      ip: asset.ip,
      port: asset.port,
      protocol: asset.protocol,
      service: asset.service,
      serviceLabel: serviceLabel(asset.service),
      product: asset.product,
      sources: sourceLabels(asset.sources),
      sourceCount: asset.sourceCount,
      confidence: asset.confidence,
      status: asset.status,
      evidence: asset.evidence,
      firstSeenAt: asset.firstSeenAt,
      lastSeenAt: asset.lastSeenAt,
    })),
  });
}

export async function DELETE(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const id = new URL(req.url).searchParams.get("id");
  if (!id) return NextResponse.json({ error: "Provide an asset id." }, { status: 400 });
  const deleted = await prisma.discoveredAsset.deleteMany({ where: { id, ownerId: admin.userId } });
  return NextResponse.json({ deleted: deleted.count });
}

export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;

  const body = await req.json().catch(() => null);
  const parsed = createSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid asset request." }, { status: 400 });
  }

  if (parsed.data.action === "seed") {
    const candidates = parseAssetList(parsed.data.targets ?? "", 500);
    if (!candidates.length) {
      return NextResponse.json({ error: "No valid hostnames or host:port entries found." }, { status: 400 });
    }
    const result = await recordAssetCandidates(admin.userId, candidates, 500);
    return NextResponse.json({
      created: result.created,
      merged: result.merged,
      partial: result.partial,
      accepted: result.assets.length,
      warnings: result.partial ? ["Asset list truncated at 500 entries."] : [],
    });
  }

  const discovered = await discoverDomainAssets(parsed.data.domain!, {
    maxHosts: parsed.data.maxHosts,
    maxCandidates: 250,
  });
  const result = await recordAssetCandidates(admin.userId, discovered.candidates, 250);
  return NextResponse.json({
    created: result.created,
    merged: result.merged,
    partial: result.partial || discovered.stats.truncated,
    accepted: result.assets.length,
    stats: discovered.stats,
    warnings: discovered.warnings,
  });
}
