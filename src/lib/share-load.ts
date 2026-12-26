import { cookies } from "next/headers";
import { prisma } from "@/lib/db";
import { SHARE_COOKIE, isShareActive, verifyShareViewToken } from "@/lib/share";

export type SharedScanPayload = {
  id: string;
  type: string;
  status: string;
  summary: string | null;
  /** Used only to derive coverage warnings; never rendered wholesale. */
  evidence: string | null;
  riskScore: number;
  createdAt: Date;
  targetName: string;
  targetReference: string | null;
  findings: Array<{
    id: string;
    title: string;
    severity: string;
    category: string;
    description: string;
    evidence: string | null;
    remediation: string | null;
    references: string | null;
  }>;
  exploitRuns: Array<{
    kind: string;
    status: string;
    success: boolean;
    outcome: string;
    sideEffects: string | null;
    target: string;
    evidence: string | null;
    storeSecrets: boolean;
    createdAt: Date;
  }>;
};

/** Load a scan for public share viewing if the share is active and the view cookie matches. */
export async function loadSharedScan(token: string): Promise<
  | { ok: true; unlocked: true; scan: SharedScanPayload }
  | { ok: true; unlocked: false; meta: { targetName: string; type: string; createdAt: Date } }
  | { ok: false; reason: "missing" | "revoked" | "expired" }
> {
  const share = await prisma.scanShare.findUnique({
    where: { token },
    include: {
      scan: {
        include: {
          target: { select: { name: true, reference: true } },
          findings: { orderBy: { createdAt: "asc" } },
          exploitRuns: {
            orderBy: { createdAt: "asc" },
            select: {
              kind: true,
              status: true,
              success: true,
              outcome: true,
              sideEffects: true,
              target: true,
              evidence: true,
              storeSecrets: true,
              createdAt: true,
            },
          },
        },
      },
    },
  });

  if (!share) return { ok: false, reason: "missing" };
  if (share.revokedAt) return { ok: false, reason: "revoked" };
  if (share.expiresAt && share.expiresAt.getTime() < Date.now()) return { ok: false, reason: "expired" };
  if (!isShareActive(share) || share.scan.status !== "DONE") return { ok: false, reason: "revoked" };

  const meta = {
    targetName: share.scan.target.name,
    type: share.scan.type,
    createdAt: share.scan.createdAt,
  };

  const jar = await cookies();
  const jwt = jar.get(SHARE_COOKIE)?.value;
  if (!jwt) return { ok: true, unlocked: false, meta };

  const view = await verifyShareViewToken(jwt);
  if (!view || view.token !== token || view.shareId !== share.id) {
    return { ok: true, unlocked: false, meta };
  }

  return {
    ok: true,
    unlocked: true,
    scan: {
      id: share.scan.id,
      type: share.scan.type,
      status: share.scan.status,
      summary: share.scan.summary,
      evidence: share.scan.evidence,
      riskScore: share.scan.riskScore,
      createdAt: share.scan.createdAt,
      targetName: share.scan.target.name,
      targetReference: share.scan.target.reference,
      findings: share.scan.findings.map((f) => ({
        id: f.id,
        title: f.title,
        severity: f.severity,
        category: f.category,
        description: f.description,
        evidence: f.evidence,
        remediation: f.remediation,
        references: f.references,
      })),
      exploitRuns: share.scan.exploitRuns.map((r) => ({
        kind: r.kind,
        status: r.status,
        success: r.success,
        outcome: r.outcome,
        sideEffects: r.sideEffects,
        target: r.target,
        evidence: r.evidence,
        storeSecrets: r.storeSecrets,
        createdAt: r.createdAt,
      })),
    },
  };
}
