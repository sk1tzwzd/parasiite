import { prisma } from "@/lib/db";
import { executeExistingScan, type RunScanInput } from "@/lib/scan-service";

/** Past this age a RUNNING scan is abandoned (worker died or hung past the wall). */
export const STALE_RUNNING_MS = 40 * 60_000;
/**
 * Boot policy: only scans that were started moments before a restart are
 * resumed, and never more than a handful. Everything else is marked as
 * interrupted so a deploy can never trigger a burst of scans / AI calls.
 */
const BOOT_RESUME_MAX_AGE_MS = 10 * 60_000;
const BOOT_RESUME_MAX = 5;

/** In-process dedupe so after()/poll/instrumentation can't double-run the same scan. */
const activeWorkers = new Set<string>();
let reclaimGate: Promise<{ resumed: number; abandoned: number }> | null = null;

type ScanConfig = Partial<RunScanInput> & {
  type?: string;
  url?: string;
  host?: string;
};

function parseConfig(raw: string | null | undefined): ScanConfig | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as ScanConfig;
  } catch {
    return null;
  }
}

function inputFromConfig(cfg: ScanConfig): RunScanInput | null {
  const type = (cfg.type || "WEBSITE") as RunScanInput["type"];
  if (type === "WEBSITE") {
    if (!cfg.url?.trim()) return null;
    return {
      type: "WEBSITE",
      url: cfg.url,
      authorized: cfg.authorized !== false,
      activeTests: cfg.activeTests !== false,
      deep: cfg.deep === true || cfg.activeTests !== false,
      maxPages: cfg.maxPages,
      maxDepth: cfg.maxDepth,
      customHeader: cfg.customHeader,
      rateLimit: cfg.rateLimit,
      proxies: cfg.proxies,
    };
  }
  if (type === "SECRETS") {
    if (!cfg.url?.trim()) return null;
    return { type: "SECRETS", url: cfg.url, validate: !!cfg.validate };
  }
  if (type === "NETWORK") {
    if (!cfg.host?.trim()) return null;
    return {
      type: "NETWORK",
      host: cfg.host,
      authorized: cfg.authorized !== false,
      ports: cfg.ports,
    };
  }
  if (type === "AIINFRA") {
    if (!cfg.host?.trim()) return null;
    return {
      type: "AIINFRA",
      host: cfg.host,
      authorized: cfg.authorized !== false,
      ports: cfg.ports,
      customHeader: cfg.customHeader,
      rateLimit: cfg.rateLimit,
      proxies: cfg.proxies,
    };
  }
  if (type === "LLM") {
    if (!cfg.url?.trim()) return null;
    return {
      type: "LLM",
      url: cfg.url,
      authorized: cfg.authorized !== false,
      customHeader: cfg.customHeader,
      rateLimit: cfg.rateLimit,
      proxies: cfg.proxies,
    };
  }
  return null;
}

async function abandonScan(scanId: string, reason: string) {
  await prisma.scan.update({
    where: { id: scanId },
    data: {
      status: "ERROR",
      error: reason.slice(0, 2000),
      summary: "Scan did not finish — re-run from New Scan.",
    },
  });
}

/**
 * Start (or no-op if already running in this process) a background worker for a
 * scan row. Used by the scans route, boot recovery, and the detail-page poll so
 * a container restart cannot leave scans RUNNING forever.
 */
export function startScanWorker(
  scanId: string,
  targetId: string,
  input: RunScanInput
): Promise<void> {
  if (activeWorkers.has(scanId)) return Promise.resolve();
  activeWorkers.add(scanId);
  return executeExistingScan(scanId, targetId, input).finally(() => {
    activeWorkers.delete(scanId);
  });
}

/** True when this process already has a live worker for the scan. */
export function isScanWorkerActive(scanId: string): boolean {
  return activeWorkers.has(scanId);
}

/**
 * If a RUNNING scan has no live worker in this process, re-kick it from
 * scanConfig (or abandon if too old / not resumable). Safe to call from the
 * detail-page poll path.
 */
export async function ensureScanWorkerForId(scanId: string): Promise<"active" | "resumed" | "abandoned" | "skip"> {
  if (activeWorkers.has(scanId)) return "active";

  const scan = await prisma.scan.findUnique({
    where: { id: scanId },
    select: {
      id: true,
      status: true,
      createdAt: true,
      type: true,
      targetId: true,
      target: { select: { scanConfig: true, reference: true } },
    },
  });
  if (!scan || (scan.status !== "RUNNING" && scan.status !== "PENDING")) return "skip";

  const age = Date.now() - scan.createdAt.getTime();
  if (age > STALE_RUNNING_MS) {
    await abandonScan(
      scan.id,
      `Scan abandoned after ${Math.round(age / 60_000)} minutes (worker restarted or timed out). Re-run from New Scan.`
    );
    return "abandoned";
  }

  const cfg = parseConfig(scan.target.scanConfig) || {};
  if (!cfg.url && scan.target.reference) cfg.url = scan.target.reference;
  if (!cfg.type) cfg.type = scan.type as RunScanInput["type"];
  const input = inputFromConfig(cfg);
  if (!input) {
    await abandonScan(scan.id, "Scan abandoned — missing saved config to resume after restart.");
    return "abandoned";
  }

  // Fire-and-forget; caller doesn't wait for the full deep scan.
  void startScanWorker(scan.id, scan.targetId, input);
  return "resumed";
}

/**
 * On process start: RUNNING rows lost their in-memory after() worker. Resume
 * only the very recent ones (a user is probably still watching them); mark the
 * rest as interrupted rather than silently re-running them.
 */
export async function reclaimOrphanedScans(): Promise<{ resumed: number; abandoned: number }> {
  if (reclaimGate) return reclaimGate;
  reclaimGate = (async () => {
    let resumed = 0;
    let abandoned = 0;
    const running = await prisma.scan.findMany({
      where: { status: { in: ["RUNNING", "PENDING"] } },
      orderBy: { createdAt: "desc" },
      take: 20,
      select: {
        id: true,
        type: true,
        createdAt: true,
        targetId: true,
        target: { select: { scanConfig: true, reference: true } },
      },
    });

    const toResume: Array<{ scanId: string; targetId: string; input: RunScanInput }> = [];

    for (const scan of running) {
      if (activeWorkers.has(scan.id)) continue;
      const age = Date.now() - scan.createdAt.getTime();
      if (age > BOOT_RESUME_MAX_AGE_MS || toResume.length >= BOOT_RESUME_MAX) {
        await abandonScan(scan.id, "Scan interrupted by a server restart — re-run it from New Scan.");
        abandoned += 1;
        continue;
      }

      const cfg = parseConfig(scan.target.scanConfig) || {};
      if (!cfg.url && scan.target.reference) cfg.url = scan.target.reference;
      if (!cfg.type) cfg.type = scan.type as RunScanInput["type"];
      const input = inputFromConfig(cfg);
      if (!input) {
        await abandonScan(scan.id, "Scan abandoned — missing saved config to resume after restart.");
        abandoned += 1;
        continue;
      }
      toResume.push({ scanId: scan.id, targetId: scan.targetId, input });
    }

    // Sequential — never fan out 10 deep Nuclei/SQLMap runs at once on a small box.
    for (const job of toResume) {
      const still = await prisma.scan.findUnique({
        where: { id: job.scanId },
        select: { status: true },
      });
      if (!still || (still.status !== "RUNNING" && still.status !== "PENDING")) continue;
      console.log(`[scan-recovery] resuming ${job.scanId} (${job.input.url || job.input.host || job.input.type})`);
      await startScanWorker(job.scanId, job.targetId, job.input);
      resumed += 1;
    }

    console.log(`[scan-recovery] done — resumed=${resumed} abandoned=${abandoned}`);
    return { resumed, abandoned };
  })().finally(() => {
    // Allow a later manual reclaim; keep gate until this pass finishes.
    reclaimGate = null;
  });

  return reclaimGate;
}
