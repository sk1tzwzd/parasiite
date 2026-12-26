import { after, NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";
import { beginManualRun, executeManualRun, getManualRun } from "@/lib/monitor";

export const dynamic = "force-dynamic";

/** Never re-scan more than this many targets per click (2 vCPU box, sequential deep scans). */
const MAX_TARGETS_PER_RUN = 20;

/** Status of the caller's current / last manual check. */
export async function GET() {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  return NextResponse.json({ run: getManualRun(user.userId) });
}

/**
 * Manual trigger ("Check for new alerts" / "Re-scan now"). Re-scans ALL of the
 * caller's monitored targets (or one target with ?targetId=) regardless of when
 * they were last scanned. Nothing runs on a schedule — this is the only way a
 * re-scan starts. Work continues in the background; poll GET for progress.
 */
export async function POST(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const targetId = new URL(req.url).searchParams.get("targetId");

  const current = getManualRun(user.userId);
  if (current && !current.finishedAt) {
    return NextResponse.json({ error: "A check is already running.", run: current }, { status: 409 });
  }

  const targets = await prisma.target.findMany({
    where: targetId
      ? { id: targetId, userId: user.userId, scanConfig: { not: null } }
      : { userId: user.userId, monitoringEnabled: true, scanConfig: { not: null } },
    select: { id: true },
    orderBy: { lastScannedAt: "asc" },
    take: MAX_TARGETS_PER_RUN,
  });

  if (targetId && targets.length === 0) {
    return NextResponse.json({ error: "Target not found or has no saved scan config." }, { status: 404 });
  }
  if (targets.length === 0) {
    return NextResponse.json({
      queued: 0,
      run: null,
      message: "No monitored targets yet. Turn monitoring on for a target first.",
    });
  }

  const ids = targets.map((t) => t.id);
  const run = beginManualRun(user.userId, ids.length);

  // Same after() + setTimeout gate pattern as /api/scans: whichever fires first
  // starts the job exactly once, and the response returns immediately.
  let gate: Promise<void> | null = null;
  const job = () => {
    if (gate) return gate;
    gate = executeManualRun(user.userId, ids).catch((e) =>
      console.error("[monitor/run]", (e as Error).message)
    );
    return gate;
  };
  after(() => {
    void job();
  });
  setTimeout(() => {
    void job();
  }, 50);

  return NextResponse.json({ queued: ids.length, run }, { status: 202 });
}
