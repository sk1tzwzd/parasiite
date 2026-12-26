import type { Instrumentation } from "next";

export async function register() {
  // After a deploy/restart, in-memory after() scan workers are gone and scans
  // would otherwise sit RUNNING forever. Shortly after boot, resume only the
  // very recent ones and mark the rest as interrupted (never a silent re-run).
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const marketingOnly = process.env.PARASIITE_MARKETING_ONLY === "1";
    setTimeout(() => {
      // Editorial research is independent of scanner workload and feature-flagged.
      // It also runs on a marketing-only node (the public site keeps publishing).
      void import("@/lib/seo/automation")
        .then(async (m) => {
          await m.recoverInterruptedSeoRuns();
          m.startSeoAutomation();
        })
        .catch((e) => console.error("[seo] scheduler start failed:", (e as Error).message));
      if (marketingOnly) {
        console.log("[workers] PARASIITE_MARKETING_ONLY=1 — scanner/hunt/scheduler workers disabled");
        return;
      }
      void import("@/lib/scan-recovery")
        .then((m) => m.reclaimOrphanedScans())
        .catch((e) => console.error("[scan-recovery] failed:", (e as Error).message));
      // A lost lease is uncertainty, not authorization to replay a write.
      void import("@/lib/campaigns/service")
        .then((m) => m.reconcileExpiredCampaigns())
        .catch((e) => console.error("[campaign-recovery] failed:", (e as Error).message));
      // Hunts and dumps are process-bound; mark orphans interrupted before the
      // scheduler can start new work.
      void import("@/lib/hunting/recovery")
        .then((m) => m.reclaimOrphanedWork())
        .catch((e) => console.error("[work-recovery] failed:", (e as Error).message));
      // Cracking jobs are process-bound too: mark interrupted, never replay.
      void import("@/lib/cracking/service")
        .then((m) => m.reclaimInterruptedCrackJobs())
        .catch((e) => console.error("[crack-recovery] failed:", (e as Error).message));
      // Recurring auto-hunts: due schedules start the normal hunt engine.
      void import("@/lib/hunting/schedules")
        .then((m) => m.startScheduler())
        .catch((e) => console.error("[scheduler] start failed:", (e as Error).message));
      // High-signal daily digest worker.
      void import("@/lib/digest")
        .then((m) => m.startDigestScheduler())
        .catch((e) => console.error("[digest] scheduler start failed:", (e as Error).message));
      // Weekly exploit-coverage watch (nuclei template refresh + alerts).
      void import("@/lib/exploit-watch")
        .then((m) => m.startExploitWatchWorker())
        .catch((e) => console.error("[exploit-watch] start failed:", (e as Error).message));
    }, 2500);
  }
}

export const onRequestError: Instrumentation.onRequestError = async (err, request, context) => {
  const { captureException } = await import("@/lib/sentry");
  await captureException(err, {
    path: request.path,
    method: request.method,
    routerKind: context.routerKind,
  });
};
