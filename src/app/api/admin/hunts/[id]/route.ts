import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { requireHiddenAdminApi, isAuthUser } from "@/lib/auth/guards";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;

  const { id } = await params;
  // Creator-scoped: another admin's hunt is indistinguishable from a missing one.
  const hunt = await prisma.vulnHunt.findFirst({
    where: { id, creatorId: admin.userId },
    include: {
      targets: {
        orderBy: { createdAt: "asc" },
        include: {
          scan: {
            select: { id: true, status: true, riskScore: true, summary: true },
          },
          scans: {
            orderBy: { createdAt: "asc" },
            include: {
              scan: { select: { id: true, type: true, status: true, riskScore: true, summary: true } },
            },
          },
        },
      },
    },
  });
  if (!hunt) return NextResponse.json({ error: "Hunt not found" }, { status: 404 });

  // Every scan a target produced (website, AI infra, LLM), not just the legacy
  // single scanId column. Exploit-grade findings feed is pooled across them.
  const targetScans = hunt.targets.flatMap((t) => [
    ...(t.scanId ? [t.scanId] : []),
    ...t.scans.map((s) => s.scanId),
  ]);
  const scanIds = Array.from(new Set(targetScans));
  const campaigns = scanIds.length
    ? await prisma.exploitCampaign.findMany({
        where: { scanId: { in: scanIds } },
        select: {
          status: true,
          operationsUsed: true,
          commandBudget: true,
          commandsUsed: true,
          responseBytesUsed: true,
          responseByteCap: true,
        },
      })
    : [];
  const findings = scanIds.length
    ? await prisma.finding.findMany({
        where: { scanId: { in: scanIds }, severity: { in: ["HIGH", "CRITICAL"] } },
        orderBy: [{ severity: "desc" }, { createdAt: "desc" }],
        take: 100,
        select: {
          id: true,
          scanId: true,
          title: true,
          severity: true,
          category: true,
          description: true,
          evidence: true,
          remediation: true,
        },
      })
    : [];

  return NextResponse.json({
    hunt: {
      id: hunt.id,
      keywords: hunt.keywords,
      status: hunt.status,
      kind: hunt.kind,
      mode: hunt.mode,
      autoScan: hunt.autoScan,
      maxTargets: hunt.maxTargets,
      autoHack: hunt.autoHack,
      reportMode: hunt.reportMode,
      activeInference: hunt.activeInference,
      storeSecrets: hunt.storeSecrets,
      persistence: hunt.persistence,
      dorkPreset: hunt.dorkPreset,
      dorkDiscovery: hunt.dorkDiscovery,
      dorkExposure: hunt.dorkExposure,
      dorkData: hunt.dorkData,
      dorkBudget: hunt.dorkBudget,
      useAssetIndex: hunt.useAssetIndex,
      stopAfterFailedProofs: hunt.stopAfterFailedProofs,
      summary: hunt.summary,
      error: hunt.error,
      cancelRequested: hunt.cancelRequested,
      createdAt: hunt.createdAt,
    },
    targets: hunt.targets.map((t) => ({
      id: t.id,
      url: t.url,
      hostname: t.hostname,
      verified: t.verified,
      verifyNote: t.verifyNote,
      status: t.status,
      discoverySource: t.discoverySource,
      serviceType: t.serviceType,
      assetId: t.assetId,
      scanId: t.scanId,
      scanStatus: t.scan?.status ?? null,
      riskScore: t.scan?.riskScore ?? null,
      scanSummary: t.scan?.summary ?? null,
      scans: t.scans.map((s) => ({
        id: s.scan.id,
        type: s.scan.type,
        purpose: s.purpose,
        status: s.scan.status,
        riskScore: s.scan.riskScore,
        summary: s.scan.summary,
      })),
    })),
    findings,
    budget: {
      targets: hunt.targets.length,
      verifiedTargets: hunt.targets.filter((t) => t.verified).length,
      scans: scanIds.length,
      campaigns: campaigns.length,
      operationsUsed: campaigns.reduce((sum, c) => sum + c.operationsUsed, 0),
      commandsUsed: campaigns.reduce((sum, c) => sum + c.commandsUsed, 0),
      commandBudget: campaigns.reduce((sum, c) => sum + c.commandBudget, 0),
      responseBytesUsed: campaigns.reduce((sum, c) => sum + c.responseBytesUsed, 0),
      responseByteCap: campaigns.reduce((sum, c) => sum + c.responseByteCap, 0),
      elapsedMs: Math.max(0, Date.now() - hunt.createdAt.getTime()),
      exploitBudget: hunt.exploitBudget,
      stopAfterFailedProofs: hunt.stopAfterFailedProofs,
      cancelled: hunt.cancelRequested,
    },
    dorkHits: await prisma.dorkHit.findMany({
      where: { huntId: hunt.id },
      orderBy: { createdAt: "desc" },
      take: 200,
      select: { id: true, url: true, hostname: true, kind: true, engine: true, query: true, fileType: true, fetched: true, findings: true },
    }),
  });
}
