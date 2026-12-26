import { NextResponse } from "next/server";
import { rm } from "node:fs/promises";
import path from "node:path";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { dumpDirectory } from "@/lib/exploits/db-dump";

const PREFIXES = ["xss:", "xss-stored:", "git-chain:", "git-cloud:", "storage-reg:"];

/** Delete only synthetic targets created by the regression harness. */
export async function POST() {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;

  const targets = await prisma.target.findMany({
    where: { userId: admin.userId, OR: PREFIXES.map((prefix) => ({ name: { startsWith: prefix } })) },
    select: { id: true },
    take: 100,
  });
  let dumps = 0;
  let scans = 0;
  let campaigns = 0;

  for (const target of targets) {
    const targetScans = await prisma.scan.findMany({ where: { targetId: target.id }, select: { id: true } });
    const scanIds = targetScans.map((scan) => scan.id);
    const findings = scanIds.length
      ? await prisma.finding.findMany({ where: { scanId: { in: scanIds } }, select: { id: true } })
      : [];
    const findingIds = findings.map((finding) => finding.id);
    const runs = findingIds.length
      ? await prisma.exploitRun.findMany({ where: { findingId: { in: findingIds } }, select: { id: true } })
      : [];
    const runIds = runs.map((run) => run.id);
    const dumpRows = await prisma.sqlDump.findMany({
      where: {
        userId: admin.userId,
        OR: [
          ...(scanIds.length ? [{ scanId: { in: scanIds } }] : []),
          ...(findingIds.length ? [{ findingId: { in: findingIds } }] : []),
          ...(runIds.length ? [{ runId: { in: runIds } }] : []),
        ],
      },
      select: { id: true },
    });
    for (const dump of dumpRows) {
      await rm(path.join(dumpDirectory(), dump.id), { recursive: true, force: true }).catch(() => null);
    }
    if (dumpRows.length) {
      dumps += (await prisma.sqlDump.deleteMany({ where: { id: { in: dumpRows.map((dump) => dump.id) } } })).count;
    }
    if (findingIds.length) {
      const rows = await prisma.exploitCampaign.findMany({ where: { findingId: { in: findingIds } }, select: { id: true } });
      if (rows.length) {
        campaigns += (await prisma.exploitCampaign.deleteMany({ where: { id: { in: rows.map((row) => row.id) } } })).count;
      }
    }
    scans += targetScans.length;
    await prisma.target.delete({ where: { id: target.id } });
  }

  return NextResponse.json({ targets: targets.length, scans, dumps, campaigns });
}
