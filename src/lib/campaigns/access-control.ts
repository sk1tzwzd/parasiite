import { prisma } from "../db";

export class ExecutionDenied extends Error {
  constructor(message = "Offensive action is not authorized for this campaign.") {
    super(message);
    this.name = "ExecutionDenied";
  }
}

/** Fresh server-side policy. Callers, roles in JSON, and UI flags are not authority. */
type AdminRecord = { role: string; status: string; exploitsEnabled: boolean } | null;
type AdminLoader = (id: string) => Promise<AdminRecord>;

export async function assertActiveAdmin(userId: string, load: AdminLoader = (id) => prisma.user.findUnique({
  where: { id },
  select: { role: true, status: true, exploitsEnabled: true },
})): Promise<void> {
  const user = await load(userId);
  if (user?.role !== "ADMIN" || user.status !== "ACTIVE" || !user.exploitsEnabled) {
    throw new ExecutionDenied("Active administrator approval and exploit enablement are required.");
  }
}

export function assertAuthorizedScanConfig(scanConfig: string | null): void {
  if (!scanConfig) throw new ExecutionDenied("Target authorization was not recorded.");
  let config: unknown;
  try { config = JSON.parse(scanConfig); } catch { throw new ExecutionDenied("Target authorization cannot be verified."); }
  if (!config || typeof config !== "object" || (config as { authorized?: unknown }).authorized !== true) {
    throw new ExecutionDenied("Target is not explicitly authorized for active exploitation.");
  }
}

export function isExecutionDenied(error: unknown): error is ExecutionDenied {
  return error instanceof ExecutionDenied;
}
