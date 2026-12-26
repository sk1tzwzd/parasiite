import { NextResponse } from "next/server";
import { createHash, createHmac } from "node:crypto";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { openSecret } from "@/lib/campaigns/vault";
import { buyerPresetFor, credentialCsvCell, credentialRank, credentialValue } from "@/lib/loot/credentials";
import { buildStoredZip } from "@/lib/util/zip";

export const dynamic = "force-dynamic";

const MAX_EXPORT = 5_000;
const KINDS = new Set(["LOGIN", "API_KEY", "WALLET", "SSH_KEY", "CONNECTION", "OTHER"]);
const SOURCES = new Set(["DUMP", "DARKWEB", "GIT", "FILE", "HARVEST"]);

function csvList(value: string | null, allowed: Set<string>): string[] {
  return (value ?? "").split(",").map((entry) => entry.trim()).filter((entry) => allowed.has(entry));
}

function dateParam(value: string | null): Date | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

export async function GET(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const params = new URL(req.url).searchParams;
  const preview = params.get("preview") === "1";
  const kinds = csvList(params.get("kind"), KINDS);
  const sources = csvList(params.get("source"), SOURCES);
  const validation = params.get("validation")?.trim() || "";
  const preset = params.get("preset")?.trim() || "";
  const query = params.get("q")?.trim().slice(0, 120) || "";
  const since = dateParam(params.get("since"));
  const until = dateParam(params.get("until"));
  const minValue = Math.max(0, Number(params.get("minValue") ?? 0) || 0);
  const bundlePreset = buyerPresetFor(params.get("bundle"));

  const rows = await prisma.lootCredential.findMany({
    where: {
      userId: maybe.userId,
      ...(kinds.length ? { kind: { in: kinds } } : {}),
      ...(sources.length ? { sourceKind: { in: sources } } : {}),
      ...(validation ? { validationStatus: validation } : {}),
      ...(preset ? { preset } : {}),
      ...(since || until ? { lastSeenAt: { ...(since ? { gte: since } : {}), ...(until ? { lte: until } : {}) } } : {}),
      ...(query
        ? {
            OR: [
              { login: { contains: query } },
              { provider: { contains: query } },
              { label: { contains: query } },
              { sourceUrl: { contains: query } },
            ],
          }
        : {}),
    },
    orderBy: { lastSeenAt: "desc" },
    take: MAX_EXPORT,
  });

  const selected = rows
    .filter((row) => (bundlePreset ? bundlePreset.match(row) : true))
    .map((row) => ({
      row,
      value: credentialValue(row.kind, row.validationStatus),
      rank: credentialRank(row),
    }))
    .filter((entry) => entry.value >= minValue)
    .sort((a, b) => b.rank - a.rank || b.row.lastSeenAt.getTime() - a.row.lastSeenAt.getTime());

  const counts: Record<string, number> = {};
  for (const entry of selected) counts[entry.row.kind] = (counts[entry.row.kind] ?? 0) + 1;
  const valueTotal = selected.reduce((sum, entry) => sum + entry.value, 0);
  const filterSummary = { kinds, sources, validation: validation || null, preset: preset || null, bundle: bundlePreset?.id ?? null, query: query || null, since: since?.toISOString() ?? null, until: until?.toISOString() ?? null, minValue };

  if (preview) {
    return NextResponse.json({
      total: selected.length,
      counts,
      valueTotal,
      filters: filterSummary,
      sample: selected.slice(0, 8).map((entry) => ({
        id: entry.row.id,
        kind: entry.row.kind,
        login: entry.row.login,
        provider: entry.row.provider,
        label: entry.row.label,
        masked: entry.row.masked,
        source: entry.row.sourceUrl,
        validation: entry.row.validationStatus,
        confidence: entry.row.confidence,
        value: entry.value,
      })),
    });
  }

  if (!selected.length) {
    return NextResponse.json({ error: "No credentials match this bundle filter." }, { status: 404 });
  }

  const logins: string[] = ["kind,login,password,provider,label,source,validation,confidence,value,last_seen"];
  const apiKeys: string[] = [];
  const walletRows: string[] = [];
  const sshRows: string[] = [];
  const other: string[] = [];
  let decrypted = 0;
  let failed = 0;

  for (const { row, value } of selected) {
    let secret = "";
    try {
      secret = openSecret(row.secretCipher);
      decrypted++;
    } catch {
      failed++;
      secret = `(vault decode failed; masked value ${row.masked})`;
    }
    const base = {
      provider: row.provider,
      label: row.label,
      source: row.sourceUrl,
      source_kind: row.sourceKind,
      validation: row.validationStatus,
      confidence: row.confidence,
      value,
      last_seen: row.lastSeenAt.toISOString(),
    };
    if (row.kind === "LOGIN") {
      logins.push([
        "LOGIN", row.login ?? "", secret, row.provider, row.label, row.sourceUrl,
        row.validationStatus, String(row.confidence), String(value), row.lastSeenAt.toISOString(),
      ].map((cell) => credentialCsvCell(cell)).join(","));
    } else if (row.kind === "API_KEY" || row.kind === "CONNECTION") {
      apiKeys.push(JSON.stringify({ ...base, kind: row.kind, key: secret }));
    } else if (row.kind === "WALLET") {
      walletRows.push([
        "WALLET", row.login ?? "", secret, row.provider, row.label, row.sourceUrl,
        row.validationStatus, String(row.confidence), String(value), row.lastSeenAt.toISOString(),
      ].map((cell) => credentialCsvCell(cell)).join(","));
    } else if (row.kind === "SSH_KEY") {
      sshRows.push([
        "SSH_KEY", row.login ?? "", secret, row.provider, row.label, row.sourceUrl,
        row.validationStatus, String(row.confidence), String(value), row.lastSeenAt.toISOString(),
      ].map((cell) => credentialCsvCell(cell)).join(","));
    } else {
      other.push(JSON.stringify({ ...base, kind: row.kind, secret }));
    }
  }

  const dataFiles: Array<{ path: string; content: Buffer | string }> = [];
  if (logins.length > 1) dataFiles.push({ path: "logins.csv", content: logins.join("\n") + "\n" });
  if (apiKeys.length) dataFiles.push({ path: "api_keys.jsonl", content: apiKeys.join("\n") + "\n" });
  if (walletRows.length) dataFiles.push({ path: "wallets.csv", content: ["kind,login,secret,provider,label,source,validation,confidence,value,last_seen", ...walletRows].join("\n") + "\n" });
  if (sshRows.length) dataFiles.push({ path: "ssh_keys.csv", content: ["kind,login,private_key,provider,label,source,validation,confidence,value,last_seen", ...sshRows].join("\n") + "\n" });
  if (other.length) dataFiles.push({ path: "other.jsonl", content: other.join("\n") + "\n" });

  const checksums: Record<string, string> = {};
  for (const file of dataFiles.slice().sort((a, b) => a.path.localeCompare(b.path))) {
    checksums[file.path] = createHash("sha256").update(file.content).digest("hex");
  }
  const checksumPayload = Object.entries(checksums)
    .map(([path, hash]) => `${hash}  ${path}`)
    .join("\n");
  const signingKey = process.env.EXPORT_SIGNING_KEY || process.env.AUTH_SECRET || "";
  const signature = signingKey
    ? createHmac("sha256", signingKey).update(checksumPayload).digest("hex")
    : null;
  const keyFingerprint = signingKey
    ? createHash("sha256").update(signingKey).digest("hex").slice(0, 16)
    : null;

  const manifest = {
    generatedAt: new Date().toISOString(),
    total: selected.length,
    decrypted,
    failed,
    counts,
    valueTotal,
    filters: filterSummary,
    bundlePreset: bundlePreset ? { id: bundlePreset.id, label: bundlePreset.label } : null,
    logins: logins.length - 1,
    apiKeys: apiKeys.length,
    wallets: walletRows.length,
    sshKeys: sshRows.length,
    other: other.length,
    checksums,
    checksumFile: "checksums.sha256",
    signature,
    signatureAlgorithm: signature ? "HMAC-SHA256" : null,
    signingKeyFingerprint: keyFingerprint,
    note:
      "Values are decrypted only for this export; list responses stay masked. Wallets are never signed or moved. " +
      "Value and confidence are heuristics, not a price. Verify file hashes from checksums.sha256; the manifest HMAC is tamper-evident when the signing key is known.",
  };
  const files: Array<{ path: string; content: Buffer | string }> = [
    ...dataFiles,
    { path: "manifest.json", content: JSON.stringify(manifest, null, 2) },
    { path: "checksums.sha256", content: checksumPayload + "\n" },
  ];

  const zip = buildStoredZip(files);
  return new NextResponse(new Uint8Array(zip), {
    headers: {
      "Content-Type": "application/zip",
      "Content-Disposition": `attachment; filename="parasiite-bundle-${Date.now()}.zip"`,
      "Cache-Control": "no-store",
    },
  });
}
