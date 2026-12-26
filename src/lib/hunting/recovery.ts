/**
 * Boot reconciliation for work that only existed in the previous process.
 *
 * Hunts and dumps run inside the app process. After a restart their in-memory
 * workers are gone, so they are marked interrupted with an explicit reason
 * rather than left spinning forever. Campaigns that may have produced a remote
 * effect are marked RECONCILE_REQUIRED; nothing is replayed automatically.
 */
import { prisma } from "../db";

const ACTIVE_HUNT_STATUSES = ["DISCOVERING", "SCANNING", "EXPLOITING"] as const;

export async function reclaimOrphanedWork(): Promise<{ hunts: number; dumps: number; campaigns: number }> {
  const hunts = await prisma.vulnHunt.findMany({
    where: { status: { in: [...ACTIVE_HUNT_STATUSES] } },
    select: { id: true },
  });
  for (const hunt of hunts) {
    await prisma.vulnHunt.updateMany({
      where: { id: hunt.id, status: { in: [...ACTIVE_HUNT_STATUSES] } },
      data: {
        status: "ERROR",
        error: "Hunt interrupted by an application restart. Findings and targets were retained; start a new hunt to continue.",
      },
    });
    await prisma.huntTarget.updateMany({
      where: { huntId: hunt.id, status: { in: ["VERIFIED", "SCANNING"] } },
      data: { status: "INTERRUPTED" },
    });
  }

  const dumps = await prisma.sqlDump.updateMany({
    where: { status: "RUNNING" },
    data: {
      status: "ERROR",
      error: "Dump interrupted by an application restart. Partial files may remain on disk.",
      finishedAt: new Date(),
    },
  });

  const campaigns = await prisma.exploitCampaign.findMany({
    where: { status: { in: ["RUNNING", "COMMAND_RUNNING"] } },
    select: { id: true, status: true },
  });
  if (campaigns.length) {
    await prisma.exploitCampaign.updateMany({
      where: { id: { in: campaigns.map((campaign) => campaign.id) }, status: { in: ["RUNNING", "COMMAND_RUNNING"] } },
      data: {
        status: "RECONCILE_REQUIRED",
        error: "Application restarted during execution. A remote effect may already have occurred; inspect before retrying.",
      },
    });
    await prisma.campaignStep.updateMany({
      where: { campaignId: { in: campaigns.map((campaign) => campaign.id) }, status: { in: ["DISPATCHED", "RUNNING"] } },
      data: { status: "RECONCILE_REQUIRED" },
    });
  }

  if (hunts.length || dumps.count || campaigns.length) {
    console.log(`[work-recovery] hunts=${hunts.length} dumps=${dumps.count} campaigns=${campaigns.length}`);
  }
  return { hunts: hunts.length, dumps: dumps.count, campaigns: campaigns.length };
}
