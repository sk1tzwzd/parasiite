/**
 * Slow, read-only credential validation.
 *
 * Only providers with a safe GET/read endpoint are checked. Logins, wallets,
 * SSH keys and connection strings are not sent anywhere. A row is not checked
 * again for six hours unless `force` is set; bulk checks pick at most one per
 * provider and skip anything checked in the last 20 hours.
 */
import { prisma } from "../db";
import { openSecret } from "../campaigns/vault";
import { validateSecret } from "../scanners/secrets";

export const SUPPORTED_DETECTORS = new Set([
  "openai",
  "anthropic",
  "github",
  "github_pat",
  "gitlab",
  "stripe",
  "sendgrid",
  "huggingface",
  "npm",
  "slack",
  "google_api",
  "discord",
  "cloudflare",
  "digitalocean",
  "mailgun",
]);

const SINGLE_COOLDOWN_MS = 6 * 60 * 60_000;
const BULK_COOLDOWN_MS = 20 * 60 * 60_000;

export type ValidationResult = {
  id: string;
  kind: string;
  provider: string;
  status: string;
  detail: string;
  checkedAt: string | null;
  sent: boolean;
};

function statusFor(value: string): string {
  const upper = value.toUpperCase();
  return ["ACTIVE", "INACTIVE", "UNKNOWN", "SKIPPED"].includes(upper) ? upper : "UNKNOWN";
}

export async function validateCredential(input: {
  userId: string;
  id: string;
  force?: boolean;
}): Promise<ValidationResult | null> {
  const row = await prisma.lootCredential.findFirst({ where: { id: input.id, userId: input.userId } });
  if (!row) return null;
  const recent = row.lastCheckedAt && Date.now() - row.lastCheckedAt.getTime() < SINGLE_COOLDOWN_MS;
  if (recent && !input.force) {
    return {
      id: row.id,
      kind: row.kind,
      provider: row.provider,
      status: row.validationStatus,
      detail: "Checked recently; no provider request sent.",
      checkedAt: row.lastCheckedAt?.toISOString() ?? null,
      sent: false,
    };
  }
  if (row.kind !== "API_KEY" || !row.detectorId || !SUPPORTED_DETECTORS.has(row.detectorId)) {
    const checkedAt = new Date();
    await prisma.lootCredential.update({
      where: { id: row.id },
      data: {
        validationStatus: "SKIPPED",
        validationDetail: row.kind !== "API_KEY"
          ? "No safe read-only validator for this credential kind."
          : "No safe read-only validator for this provider.",
        lastCheckedAt: checkedAt,
      },
    });
    return {
      id: row.id,
      kind: row.kind,
      provider: row.provider,
      status: "SKIPPED",
      detail: "No safe read-only validator for this credential kind/provider.",
      checkedAt: checkedAt.toISOString(),
      sent: false,
    };
  }

  const secret = openSecret(row.secretCipher);
  const validation = await validateSecret({
    detectorId: row.detectorId,
    provider: row.provider,
    label: row.label,
    type: "api_key",
    masked: row.masked,
    secret,
    index: 0,
  });
  const status = statusFor(validation.status);
  const checkedAt = new Date();
  await prisma.lootCredential.update({
    where: { id: row.id },
    data: {
      validationStatus: status,
      validationDetail: validation.detail.slice(0, 500),
      lastCheckedAt: checkedAt,
    },
  });
  return {
    id: row.id,
    kind: row.kind,
    provider: row.provider,
    status,
    detail: validation.detail.slice(0, 500),
    checkedAt: checkedAt.toISOString(),
    sent: true,
  };
}

/** Validate a small batch, at most one credential per provider. */
export async function validateNext(userId: string, limit = 5): Promise<{ checked: number; results: ValidationResult[] }> {
  const cutoff = new Date(Date.now() - BULK_COOLDOWN_MS);
  const candidates = await prisma.lootCredential.findMany({
    where: {
      userId,
      kind: "API_KEY",
      detectorId: { in: [...SUPPORTED_DETECTORS] },
      OR: [{ lastCheckedAt: null }, { lastCheckedAt: { lt: cutoff } }],
    },
    orderBy: [{ lastCheckedAt: "asc" }, { lastSeenAt: "desc" }],
    take: Math.max(10, Math.min(limit * 4, 40)),
    select: { id: true, provider: true },
  });
  const chosen: string[] = [];
  const providers = new Set<string>();
  for (const candidate of candidates) {
    if (chosen.length >= Math.max(1, Math.min(limit, 5))) break;
    if (providers.has(candidate.provider)) continue;
    providers.add(candidate.provider);
    chosen.push(candidate.id);
  }
  const results: ValidationResult[] = [];
  for (const id of chosen) {
    const result = await validateCredential({ userId, id, force: true }).catch(() => null);
    if (result) results.push(result);
  }
  return { checked: results.length, results };
}
