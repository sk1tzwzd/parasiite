import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { prisma } from "@/lib/db";
import { serviceLabel } from "@/lib/hunting/assets";

type TimelineEvent = {
  at: Date;
  kind: "SOURCE" | "VERIFIED" | "SCANNED" | "FINDING" | "CAMPAIGN" | "PROOF" | "DUMP";
  title: string;
  status?: string;
  detail?: string;
};

function sources(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw || "[]") as unknown;
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === "string") : [];
  } catch {
    return [];
  }
}

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const { id } = await params;

  const asset = await prisma.discoveredAsset.findFirst({
    where: { id, ownerId: admin.userId },
    include: {
      huntTargets: {
        orderBy: { createdAt: "asc" },
        include: {
          hunt: { select: { id: true, keywords: true, status: true } },
          scan: { select: { id: true, type: true, status: true, riskScore: true, summary: true } },
          scans: {
            include: { scan: { select: { id: true, type: true, status: true, riskScore: true, summary: true } } },
          },
        },
      },
    },
  });
  if (!asset) return NextResponse.json({ error: "Asset not found." }, { status: 404 });

  const scanIds = new Set<string>();
  const targetScans = new Map<string, { type: string; status: string; purpose: string; at: Date }>();
  for (const target of asset.huntTargets) {
    if (target.scan) {
      scanIds.add(target.scan.id);
      targetScans.set(target.scan.id, {
        type: target.scan.type,
        status: target.scan.status,
        purpose: "WEBSITE",
        at: target.createdAt,
      });
    }
    for (const row of target.scans) {
      scanIds.add(row.scanId);
      targetScans.set(row.scanId, {
        type: row.scan.type,
        status: row.scan.status,
        purpose: row.purpose,
        at: row.createdAt,
      });
    }
  }

  const ids = [...scanIds];
  const findings = ids.length
    ? await prisma.finding.findMany({
        where: { scanId: { in: ids }, severity: { in: ["HIGH", "CRITICAL"] } },
        orderBy: { createdAt: "asc" },
        select: { id: true, scanId: true, title: true, severity: true, createdAt: true },
      })
    : [];
  const findingIds = findings.map((f) => f.id);
  const runs = await prisma.exploitRun.findMany({
    where: {
      userId: admin.userId,
      OR: [
        ...(ids.length ? [{ scanId: { in: ids } }] : []),
        ...(findingIds.length ? [{ findingId: { in: findingIds } }] : []),
      ],
    },
    orderBy: { createdAt: "asc" },
    select: {
      id: true,
      findingId: true,
      scanId: true,
      kind: true,
      status: true,
      success: true,
      outcome: true,
      createdAt: true,
      finishedAt: true,
      error: true,
    },
  });
  const runIds = runs.map((r) => r.id);
  const campaigns = await prisma.exploitCampaign.findMany({
    where: {
      creatorId: admin.userId,
      findingId: { in: findingIds },
    },
    orderBy: { createdAt: "asc" },
    select: {
      id: true,
      findingId: true,
      connector: true,
      status: true,
      operationBudget: true,
      operationsUsed: true,
      commandBudget: true,
      commandsUsed: true,
      responseByteCap: true,
      responseBytesUsed: true,
      createdAt: true,
      finishedAt: true,
      error: true,
    },
  });
  const dumps = await prisma.sqlDump.findMany({
    where: {
      userId: admin.userId,
      OR: [
        ...(ids.length ? [{ scanId: { in: ids } }] : []),
        ...(findingIds.length ? [{ findingId: { in: findingIds } }] : []),
        ...(runIds.length ? [{ runId: { in: runIds } }] : []),
      ],
    },
    orderBy: { createdAt: "asc" },
    select: {
      id: true,
      kind: true,
      profile: true,
      status: true,
      truncatedReason: true,
      totalTables: true,
      totalRows: true,
      credentialRows: true,
      bytes: true,
      createdAt: true,
      finishedAt: true,
    },
  });

  const events: TimelineEvent[] = [
    {
      at: asset.firstSeenAt,
      kind: "SOURCE",
      title: `Discovered via ${sources(asset.sources).join(", ") || "manual import"}`,
      detail: `${asset.identityKey} · ${serviceLabel(asset.service)} · confidence ${asset.confidence}`,
    },
  ];
  for (const target of asset.huntTargets) {
    if (target.verified) {
      events.push({
        at: target.createdAt,
        kind: "VERIFIED",
        title: "Live service verified",
        status: target.status,
        detail: target.verifyNote ?? undefined,
      });
    }
    for (const [scanId, scan] of targetScans) {
      if (!target.scans.some((row) => row.scanId === scanId) && target.scanId !== scanId) continue;
      events.push({
        at: scan.at,
        kind: "SCANNED",
        title: `${scan.purpose} scan · ${scan.type}`,
        status: scan.status,
        detail: `scan ${scanId}`,
      });
    }
  }
  for (const finding of findings) {
    events.push({
      at: finding.createdAt,
      kind: "FINDING",
      title: finding.title,
      status: finding.severity,
      detail: `finding ${finding.id}`,
    });
  }
  for (const campaign of campaigns) {
    events.push({
      at: campaign.createdAt,
      kind: "CAMPAIGN",
      title: `${campaign.connector} campaign`,
      status: campaign.status,
      detail: `operations ${campaign.operationsUsed}/${campaign.operationBudget} · commands ${campaign.commandsUsed}/${campaign.commandBudget} · response ${campaign.responseBytesUsed}/${campaign.responseByteCap} bytes${campaign.error ? ` · ${campaign.error.slice(0, 160)}` : ""}`,
    });
  }
  for (const run of runs) {
    events.push({
      at: run.finishedAt ?? run.createdAt,
      kind: "PROOF",
      title: `${run.kind} ${run.success ? "completed" : "attempted"}`,
      status: run.outcome,
      detail: `run ${run.id}${run.error ? ` · ${run.error.slice(0, 160)}` : ""}`,
    });
  }
  for (const dump of dumps) {
    events.push({
      at: dump.finishedAt ?? dump.createdAt,
      kind: "DUMP",
      title: `${dump.kind} ${dump.profile} dump`,
      status: dump.status,
      detail: `${dump.totalTables} table(s) · ${dump.totalRows} row(s) · ${dump.credentialRows} credential row(s) · ${dump.bytes} bytes${dump.truncatedReason ? ` · partial: ${dump.truncatedReason}` : ""}`,
    });
  }

  events.sort((a, b) => a.at.getTime() - b.at.getTime());
  return NextResponse.json({
    asset: {
      id: asset.id,
      identityKey: asset.identityKey,
      hostname: asset.hostname,
      ip: asset.ip,
      port: asset.port,
      service: asset.service,
      serviceLabel: serviceLabel(asset.service),
      status: asset.status,
      sources: sources(asset.sources),
      confidence: asset.confidence,
      firstSeenAt: asset.firstSeenAt,
      lastSeenAt: asset.lastSeenAt,
    },
    counts: {
      targets: asset.huntTargets.length,
      scans: scanIds.size,
      findings: findings.length,
      campaigns: campaigns.length,
      runs: runs.length,
      dumps: dumps.length,
    },
    timeline: events.map((event) => ({ ...event, at: event.at })),
  });
}
