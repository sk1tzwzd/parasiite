/**
 * Normalized credential inventory.
 *
 * Every harvested secret, dark-web pair, `.git`/file-grab secret and dump
 * credential can be recorded once per (owner, kind, fingerprint). Raw values are
 * encrypted with the existing vault; list responses only return masked values.
 */
import { prisma } from "../db";
import { accessFingerprint, openSecret, sealSecret } from "../campaigns/vault";
import { detectHashFormat } from "../cracking/detect";

export type LootKind = "LOGIN" | "API_KEY" | "WALLET" | "SSH_KEY" | "CONNECTION" | "OTHER";
export type LootSource = "HARVEST" | "DUMP" | "DARKWEB" | "GIT" | "FILE" | "STEALER";

export function lootKindFor(type: string, login?: string | null): LootKind {
  if (type === "wallet") return "WALLET";
  if (type === "private_key") return "SSH_KEY";
  if (type === "api_key" || type === "token") return "API_KEY";
  if (type === "connection_string") return "CONNECTION";
  if (type === "credential" || login) return "LOGIN";
  return "OTHER";
}

export type RecordCredentialInput = {
  userId: string;
  kind: LootKind;
  login?: string | null;
  label: string;
  provider: string;
  secret: string;
  masked: string;
  sourceUrl: string;
  sourceKind: LootSource;
  sourceId?: string | null;
  preset?: string | null;
  detectorId?: string | null;
  validationStatus?: string;
  validationDetail?: string | null;
  lastCheckedAt?: Date | null;
};

/** Upsert one credential. Returns true when a new row was created. */
export async function recordCredential(input: RecordCredentialInput): Promise<boolean> {
  const secret = input.secret.trim();
  if (!secret || secret.length > 16_384) return false;
  const login = input.login?.trim().slice(0, 320) || null;
  // Display casing is preserved, but dedupe is case-insensitive for logins.
  const fingerprint = accessFingerprint(`loot:${input.kind}`, (login ?? "").toLowerCase(), secret);
  const confidence = provenanceConfidence(input.sourceKind, input.validationStatus ?? "UNVALIDATED");
  // Self-describing hash formats (WordPress phpass, bcrypt, MySQL, JWT…) become
  // cracking candidates automatically. Unknown hex is never guessed here.
  const hashFormat = detectHashFormat(secret);
  const existing = await prisma.lootCredential.findUnique({
    where: { userId_kind_fingerprint: { userId: input.userId, kind: input.kind, fingerprint } },
    select: { id: true, confidence: true },
  });
  if (existing) {
    await prisma.lootCredential.update({
      where: { id: existing.id },
      data: {
        lastSeenAt: new Date(),
        seenCount: { increment: 1 },
        sourceCount: { increment: 1 },
        confidence: Math.max(existing.confidence, confidence),
        ...(input.detectorId ? { detectorId: input.detectorId } : {}),
        ...(input.validationStatus && input.validationStatus !== "UNVALIDATED" ? { validationStatus: input.validationStatus } : {}),
        ...(input.validationDetail ? { validationDetail: input.validationDetail } : {}),
        ...(input.lastCheckedAt ? { lastCheckedAt: input.lastCheckedAt } : {}),
        ...(hashFormat ? { hashType: hashFormat.id } : {}),
      },
    });
    return false;
  }
  await prisma.lootCredential.create({
    data: {
      userId: input.userId,
      kind: input.kind,
      login,
      label: input.label.slice(0, 120),
      provider: input.provider.slice(0, 80),
      secretCipher: sealSecret(secret),
      fingerprint,
      masked: input.masked.slice(0, 320),
      sourceUrl: input.sourceUrl.slice(0, 2_000),
      sourceKind: input.sourceKind,
      sourceId: input.sourceId ?? null,
      preset: input.preset ?? null,
      detectorId: input.detectorId ?? null,
      validationStatus: input.validationStatus ?? "UNVALIDATED",
      validationDetail: input.validationDetail ?? null,
      lastCheckedAt: input.lastCheckedAt ?? null,
      confidence,
      hashType: hashFormat?.id ?? null,
    },
    select: { id: true },
  });
  return true;
}

/** Convenience wrapper for existing secret detectors. */
export async function recordDetectedSecret(input: {
  userId: string;
  sourceKind: LootSource;
  sourceUrl: string;
  sourceId?: string | null;
  preset?: string | null;
  detected: { detectorId: string; provider: string; label: string; type: string; masked: string; secret: string };
}): Promise<boolean> {
  return recordCredential({
    userId: input.userId,
    kind: lootKindFor(input.detected.type),
    label: input.detected.label,
    provider: input.detected.provider,
    secret: input.detected.secret,
    masked: input.detected.masked,
    sourceUrl: input.sourceUrl,
    sourceKind: input.sourceKind,
    sourceId: input.sourceId,
    preset: input.preset,
    detectorId: input.detected.detectorId,
  });
}

/** Index existing vault rows (idempotent; bounded). */
export async function backfillCredentials(userId: string, limit = 500): Promise<{ scanned: number; inserted: number }> {
  const rows = await prisma.harvestedSecret.findMany({
    where: { userId },
    orderBy: { createdAt: "desc" },
    take: Math.min(Math.max(limit, 1), 2_000),
    select: { id: true, detectorId: true, type: true, provider: true, label: true, masked: true, sourceUrl: true, fingerprint: true, ciphertext: true, validationStatus: true },
  });
  let inserted = 0;
  for (const row of rows) {
    try {
      const secret = openSecret(row.ciphertext);
      if (row.type === "private_key") {
        // Legacy rows were classified WALLET with a WALLET-derived fingerprint.
        // Remove those and any duplicate SSH rows before re-indexing.
        const fingerprint = accessFingerprint("loot:SSH_KEY", "", secret);
        await prisma.lootCredential.deleteMany({
          where: {
            userId,
            sourceId: row.id,
            OR: [{ kind: "WALLET" }, { kind: "SSH_KEY", fingerprint: { not: fingerprint } }],
          },
        }).catch(() => null);
      }
      if (await recordCredential({
        userId,
        kind: lootKindFor(row.type),
        label: row.label,
        provider: row.provider,
        secret,
        masked: row.masked,
        sourceUrl: row.sourceUrl,
        sourceKind: "HARVEST",
        sourceId: row.id,
        detectorId: row.detectorId,
        validationStatus: row.validationStatus,
      })) {
        inserted++;
      }
    } catch {
      /* undecryptable or duplicate */
    }
  }
  return { scanned: rows.length, inserted };
}

export function credentialCsvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\r\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

const KIND_VALUE: Record<LootKind, number> = {
  WALLET: 50,
  SSH_KEY: 40,
  API_KEY: 30,
  CONNECTION: 20,
  LOGIN: 10,
  OTHER: 5,
};

/** Heuristic resale/ops value; ACTIVE credentials are worth double. */
export function credentialValue(kind: LootKind | string, validationStatus: string): number {
  const base = KIND_VALUE[kind as LootKind] ?? KIND_VALUE.OTHER;
  return validationStatus === "ACTIVE" ? base * 2 : base;
}

/** Source confidence is about provenance, not usefulness or price. */
const SOURCE_CONFIDENCE: Record<LootSource, number> = {
  STEALER: 85,
  DUMP: 80,
  GIT: 70,
  FILE: 65,
  HARVEST: 60,
  DARKWEB: 45,
};

export function provenanceConfidence(sourceKind: string, validationStatus: string): number {
  const base = SOURCE_CONFIDENCE[sourceKind as LootSource] ?? 20;
  const adjusted =
    validationStatus === "ACTIVE"
      ? base + 15
      : validationStatus === "INACTIVE"
        ? base - 15
        : validationStatus === "UNKNOWN"
          ? base - 5
          : base;
  return Math.max(0, Math.min(100, adjusted));
}

/** Freshness multiplier: full value for a week, decaying to 0.55 by 180 days. */
export function freshnessFactor(lastSeenAt: Date | string, now = Date.now()): number {
  const seen = typeof lastSeenAt === "string" ? Date.parse(lastSeenAt) : lastSeenAt.getTime();
  if (!Number.isFinite(seen)) return 0.55;
  const days = Math.max(0, (now - seen) / 86_400_000);
  if (days <= 7) return 1;
  if (days >= 180) return 0.55;
  return 1 - ((days - 7) / 173) * 0.45;
}

/** Rank for sorting only. Value and confidence remain separately visible. */
export function credentialRank(
  row: { kind: string; validationStatus: string; confidence?: number | null; lastSeenAt: Date | string },
  now = Date.now()
): number {
  const value = credentialValue(row.kind, row.validationStatus);
  const confidence = Math.max(0, Math.min(100, row.confidence ?? 20));
  return value * (0.5 + confidence / 100) * freshnessFactor(row.lastSeenAt, now);
}

export type BuyerPreset = {
  id: string;
  label: string;
  description: string;
  match: (row: { kind: string; login?: string | null; provider: string; label: string }) => boolean;
};

const hay = (row: { login?: string | null; provider: string; label: string }) =>
  `${row.login ?? ""} ${row.provider} ${row.label}`.toLowerCase();

/** Buyer-oriented packaging presets. Heuristics are disclosed in the manifest. */
export const BUYER_PRESETS: BuyerPreset[] = [
  {
    id: "all",
    label: "Everything selected",
    description: "No extra preset filter.",
    match: () => true,
  },
  {
    id: "wallets",
    label: "Wallets",
    description: "Wallet secrets only.",
    match: (row) => row.kind === "WALLET",
  },
  {
    id: "ssh",
    label: "SSH access",
    description: "SSH private keys only.",
    match: (row) => row.kind === "SSH_KEY",
  },
  {
    id: "cloud-admin",
    label: "Cloud / hosting admin",
    description: "Credentials mentioning cloud, VPS or hosting providers.",
    match: (row) =>
      /aws|amazon|azure|gcp|google cloud|cloudflare|digitalocean|linode|vultr|hetzner|heroku|ovh|hosting|vps|cpanel|whm|plesk|webmin/i.test(
        hay(row)
      ),
  },
  {
    id: "exchange-api",
    label: "Exchange / payment API",
    description: "API keys and logins for exchanges or payment providers.",
    match: (row) =>
      ["API_KEY", "LOGIN"].includes(row.kind) &&
      /binance|coinbase|kraken|okx|bybit|kucoin|bitfinex|stripe|paypal|wise|crypto|exchange|payment/i.test(hay(row)),
  },
  {
    id: "saas-admin",
    label: "SaaS admin",
    description: "Admin/owner-style logins or keys for SaaS dashboards.",
    match: (row) =>
      ["LOGIN", "API_KEY"].includes(row.kind) &&
      /\b(admin|root|owner|superuser)\b|dashboard|saas/i.test(hay(row)),
  },
  {
    id: "game-accounts",
    label: "Game / community accounts",
    description: "Game, launcher and community-platform accounts.",
    match: (row) =>
      row.kind === "LOGIN" &&
      /steam|epic|riot|roblox|minecraft|discord|battle\.net|ubisoft|ea\b|game/i.test(hay(row)),
  },
  {
    id: "crypto",
    label: "Crypto wallets + exchanges",
    description: "Wallet secrets and logins for exchanges or wallet apps.",
    match: (row) =>
      row.kind === "WALLET" ||
      /binance|coinbase|kraken|kucoin|trust ?wallet|trustwallet|metamask|phantom|exodus|blockchain\.com|crypto\.com|bybit|okx|bitget|bitfinex|atomicwallet|ledger|trezor|electrum|mexc|gate\.io|huobi|robinhood|coinspot|cryptocom|tokenpocket|zerion|sKx seed|\(sKx stealer\)/i.test(hay(row)),
  },
  {
    id: "stealer",
    label: "Botnet stealer logs",
    description: "Credentials harvested by the sKx stealer.",
    match: (row) => /\(sKx stealer\)|sKx seed|sKx config/i.test(hay(row)),
  },
];

export function buyerPresetFor(id: string | null | undefined): BuyerPreset | null {
  if (!id) return null;
  return BUYER_PRESETS.find((preset) => preset.id === id) ?? null;
}

/** Short display mask; raw values never leave the vault. */
export function maskCredential(secret: string): string {
  return secret.length <= 4 ? "*".repeat(secret.length) : `${secret.slice(0, 1)}${"*".repeat(Math.min(secret.length - 1, 8))}`;
}
