/**
 * Normalized attack-surface assets.
 *
 * Discovery sources are allowed to be noisy; this module is the single place
 * that canonicalizes a host:port, assigns a service family, merges provenance
 * and deduplicates. It performs no active probing and executes no exploit.
 */

import { isIP } from "node:net";
import { prisma } from "../db";
import type { DorkPreset } from "./dork-presets";
import type { SourceCandidate } from "./discover";

export const ASSET_SOURCES = [
  "INTERNETDB",
  "CT",
  "SEARCH",
  "SWEEP",
  "FILE",
  "SHODAN",
  "NETLAS",
  "CENSYS",
  "FOFA",
  "ZOOMEYE",
  "MANUAL",
] as const;

export type AssetSource = (typeof ASSET_SOURCES)[number];

export type AssetCandidate = {
  hostname?: string;
  ip?: string;
  port: number;
  source: AssetSource;
  protocol?: "http" | "https" | "tcp";
  service?: string;
  product?: string;
  banner?: string;
  evidence: string;
};

export type AssetQuery = {
  /** Lower-case normalized service families. */
  services?: string[];
  /** Ports that identify the service when a banner is unavailable. */
  ports?: number[];
};

export type NormalizedAsset = AssetCandidate & {
  identityKey: string;
  hostname: string;
  service: string;
  protocol: "http" | "https" | "tcp";
};

const SOURCE_CONFIDENCE: Record<AssetSource, number> = {
  INTERNETDB: 65,
  CT: 45,
  SEARCH: 50,
  SWEEP: 70,
  FILE: 60,
  SHODAN: 80,
  NETLAS: 75,
  CENSYS: 80,
  FOFA: 75,
  ZOOMEYE: 70,
  MANUAL: 55,
};

const PORT_SERVICE: Record<number, string> = {
  21: "ftp",
  22: "ssh",
  80: "http",
  443: "https",
  3000: "http",
  3306: "mysql",
  5000: "mlflow",
  5001: "docker",
  5432: "postgres",
  6379: "redis",
  6443: "kubernetes",
  8000: "http",
  8001: "triton",
  8002: "triton",
  8080: "http",
  8188: "comfyui",
  8265: "ray",
  8443: "https",
  8888: "jupyter",
  8889: "jupyter",
  9200: "elastic",
  10250: "kubelet",
  11211: "memcached",
  11434: "ollama",
  2375: "docker",
  2376: "docker",
  27017: "mongo",
  445: "smb",
  8530: "wsus",
  8531: "wsus",
};

/** Human labels for the normalized service IDs stored in the DB. */
export const SERVICE_LABELS: Record<string, string> = {
  http: "HTTP",
  https: "HTTPS",
  ssh: "SSH",
  ftp: "FTP",
  mongo: "MongoDB",
  redis: "Redis",
  elastic: "Elasticsearch",
  postgres: "PostgreSQL",
  mysql: "MySQL",
  memcached: "Memcached",
  docker: "Docker Engine",
  kubernetes: "Kubernetes API",
  kubelet: "Kubelet",
  ray: "Ray",
  jupyter: "Jupyter",
  ollama: "Ollama",
  comfyui: "ComfyUI",
  mlflow: "MLflow",
  triton: "Triton",
  s3: "S3-compatible storage",
  gcs: "Google Cloud Storage",
  azure: "Azure Blob Storage",
  smb: "SMB / NetBIOS (445)",
  wsus: "WSUS (Windows Server Update Services)",
};

export function serviceLabel(service: string | null | undefined): string {
  if (!service) return "unknown";
  return SERVICE_LABELS[service.toLowerCase()] ?? service;
}

export function serviceForPort(port: number): string {
  return PORT_SERVICE[port] ?? (port === 443 || port === 8443 ? "https" : "http");
}

export function protocolForPort(port: number): "http" | "https" | "tcp" {
  if ([443, 8443, 2376, 6443, 10250].includes(port)) return "https";
  if (port === 22 || port === 21) return "tcp";
  return "http";
}

/** Best-effort service classification from InternetDB CPEs/tags. */
export function serviceFromBanner(port: number, haystack: string): string {
  const hay = haystack.toLowerCase();
  if (/mongodb|mongo\b/.test(hay)) return "mongo";
  if (/redis/.test(hay)) return "redis";
  if (/elasticsearch|\belastic\b/.test(hay)) return "elastic";
  if (/postgres/.test(hay)) return "postgres";
  if (/mysql|mariadb/.test(hay)) return "mysql";
  if (/memcached/.test(hay)) return "memcached";
  if (/openssh|ssh/.test(hay)) return "ssh";
  if (/docker/.test(hay)) return "docker";
  if (/kubernetes|kube-apiserver/.test(hay)) return "kubernetes";
  if (/kubelet/.test(hay)) return "kubelet";
  if (/ray dashboard|ray_version/.test(hay)) return "ray";
  if (/jupyter/.test(hay)) return "jupyter";
  if (/ollama/.test(hay)) return "ollama";
  if (/comfyui/.test(hay)) return "comfyui";
  if (/mlflow/.test(hay)) return "mlflow";
  if (/triton/.test(hay)) return "triton";
  if (/\bs3\b|aws s3|minio/.test(hay)) return "s3";
  return serviceForPort(port);
}

export function confidenceForSource(source: AssetSource): number {
  return SOURCE_CONFIDENCE[source] ?? 40;
}

/** Canonical hostname shape used in keys and hunt targets. */
export function normalizeHostname(raw: string): string | null {
  let host = raw.trim().toLowerCase();
  if (!host) return null;
  try {
    if (/^https?:\/\//.test(host)) host = new URL(host).hostname;
  } catch {
    return null;
  }
  host = host.replace(/^\[/, "").replace(/\]$/, "").replace(/\.$/, "").replace(/^www\./, "");
  if (isIP(host)) return host;
  if (host.length > 253 || !/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/.test(host)) return null;
  if (host.includes("..")) return null;
  return host;
}

/**
 * Canonicalize one candidate. Prefer hostname:port; use ip:port only when no
 * hostname is available. Source evidence must be short and non-secret.
 */
export function normalizeAsset(candidate: AssetCandidate): NormalizedAsset | null {
  const port = Number(candidate.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;

  const rawHost = candidate.hostname || candidate.ip || "";
  const host = normalizeHostname(rawHost) ?? normalizeHostname(candidate.ip ?? "");
  if (!host) return null;
  const ip = candidate.ip && isIP(candidate.ip) ? candidate.ip : isIP(host) ? host : undefined;
  const service = (candidate.service || serviceFromBanner(port, candidate.product ?? candidate.banner ?? "")).toLowerCase();
  const protocol = candidate.protocol ?? protocolForPort(port);
  return {
    ...candidate,
    hostname: host,
    ip,
    port,
    service,
    protocol,
    identityKey: `${host}:${port}`,
    evidence: candidate.evidence.slice(0, 500),
    banner: candidate.banner?.slice(0, 300),
    product: candidate.product?.slice(0, 120),
  };
}

/** Parse a pasted asset list: host, host:port, URL or ip:port. Defaults to 443. */
export function parseAssetList(raw: string, max = 500): AssetCandidate[] {
  const out: AssetCandidate[] = [];
  const seen = new Set<string>();
  for (const token of raw.split(/[\s,;]+/)) {
    const value = token.trim();
    if (!value || out.length >= max) continue;

    let hostRaw = value;
    let port: number | undefined;
    try {
      if (/^https?:\/\//i.test(value)) {
        const url = new URL(value);
        hostRaw = url.hostname;
        port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
      } else {
        const match = value.match(/^([^:]+):(\d{1,5})$/);
        if (match) {
          hostRaw = match[1]!;
          port = Number(match[2]);
        }
      }
    } catch {
      continue;
    }
    const host = normalizeHostname(hostRaw);
    if (!host) continue;
    const finalPort = port ?? 443;
    if (finalPort < 1 || finalPort > 65535) continue;
    const key = `${host}:${finalPort}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      hostname: isIP(host) ? undefined : host,
      ip: isIP(host) ? host : undefined,
      port: finalPort,
      protocol: protocolForPort(finalPort),
      service: serviceForPort(finalPort),
      source: "MANUAL",
      evidence: "operator-supplied list",
    });
  }
  return out;
}

export function mergeSources(existing: string[], incoming: AssetSource): string[] {
  return Array.from(new Set([...existing, incoming])).slice(0, ASSET_SOURCES.length);
}

function parseSources(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === "string") : [];
  } catch {
    return [];
  }
}

async function recordOne(ownerId: string, candidate: NormalizedAsset): Promise<"created" | "merged"> {
  const existing = await prisma.discoveredAsset.findUnique({
    where: { ownerId_identityKey: { ownerId, identityKey: candidate.identityKey } },
    select: { id: true, sources: true, confidence: true, status: true },
  });
  const sources = mergeSources(parseSources(existing?.sources), candidate.source);
  const now = new Date();
  if (existing) {
    await prisma.discoveredAsset.update({
      where: { id: existing.id },
      data: {
        hostname: candidate.hostname,
        ip: candidate.ip ?? undefined,
        protocol: candidate.protocol,
        service: candidate.service,
        product: candidate.product ?? undefined,
        banner: candidate.banner ?? undefined,
        evidence: candidate.evidence,
        sources: JSON.stringify(sources),
        sourceCount: sources.length,
        confidence: Math.max(existing.confidence, confidenceForSource(candidate.source)),
        // A previously verified asset keeps that status; new evidence does not reset it.
        status: existing.status === "STALE" ? "CANDIDATE" : existing.status,
        lastSeenAt: now,
      },
    });
    return "merged";
  }
  await prisma.discoveredAsset.create({
    data: {
      ownerId,
      identityKey: candidate.identityKey,
      hostname: candidate.hostname,
      ip: candidate.ip,
      port: candidate.port,
      protocol: candidate.protocol,
      service: candidate.service,
      product: candidate.product,
      banner: candidate.banner,
      evidence: candidate.evidence,
      sources: JSON.stringify(sources),
      sourceCount: sources.length,
      confidence: confidenceForSource(candidate.source),
      lastSeenAt: now,
    },
  });
  return "created";
}

/**
 * Pure dedupe step used by the persistence path and by unit tests. Returns one
 * canonical candidate per identity plus the set of sources that vouched for it.
 */
export function dedupeAssetCandidates(candidates: AssetCandidate[], max = 500): {
  assets: Map<string, NormalizedAsset>;
  sources: Map<string, Set<AssetSource>>;
  partial: boolean;
} {
  const assets = new Map<string, NormalizedAsset>();
  const sources = new Map<string, Set<AssetSource>>();
  for (const candidate of candidates.slice(0, Math.max(0, max))) {
    const normalized = normalizeAsset(candidate);
    if (!normalized) continue;
    const key = normalized.identityKey;
    const sourceSet = sources.get(key) ?? new Set<AssetSource>();
    sourceSet.add(normalized.source);
    sources.set(key, sourceSet);
    const prev = assets.get(key);
    if (!prev || normalized.evidence.length > prev.evidence.length) {
      assets.set(key, normalized);
    }
  }
  return { assets, sources, partial: candidates.length > max };
}

/**
 * Store candidates with dedupe and source merging. Bounded by `max`; returns
 * counts plus the normalized rows that were accepted. A cap reports `partial`.
 */
export async function recordAssetCandidates(
  ownerId: string,
  candidates: AssetCandidate[],
  max = 500
): Promise<{ created: number; merged: number; partial: boolean; assets: NormalizedAsset[] }> {
  const { assets, sources, partial } = dedupeAssetCandidates(candidates, max);
  let created = 0;
  let merged = 0;
  const accepted: NormalizedAsset[] = [];
  for (const [key, candidate] of assets) {
    accepted.push(candidate);
    for (const source of sources.get(key) ?? []) {
      const result = await recordOne(ownerId, { ...candidate, source });
      if (result === "created") created++;
      else merged++;
    }
  }
  return { created, merged, partial, assets: accepted };
}

export async function markAssetStatus(
  ownerId: string,
  identityKey: string,
  status: string
): Promise<void> {
  await prisma.discoveredAsset
    .updateMany({ where: { ownerId, identityKey }, data: { status, lastSeenAt: new Date() } })
    .catch(() => null);
}

export function assetQueryMatches(
  asset: { service?: string | null; port: number },
  query: AssetQuery
): boolean {
  const services = (query.services ?? []).map((s) => s.toLowerCase());
  if (services.length && !services.includes((asset.service ?? "").toLowerCase())) return false;
  if (query.ports?.length && !query.ports.includes(asset.port)) return false;
  return true;
}

/** Query indexed assets for a preset. Newest and highest-confidence first. */
export async function findAssetsForPreset(ownerId: string, preset: DorkPreset, take = 40) {
  const query = preset.assetQuery;
  if (!query || (!query.services?.length && !query.ports?.length)) return [];
  const staleBefore = new Date(Date.now() - 30 * 24 * 60 * 60_000);
  const filters: Array<Record<string, unknown>> = [];
  if (query.services?.length) filters.push({ service: { in: query.services.map((s) => s.toLowerCase()) } });
  if (query.ports?.length) filters.push({ port: { in: query.ports } });
  return prisma.discoveredAsset.findMany({
    where: {
      ownerId,
      lastSeenAt: { gte: staleBefore },
      status: { not: "STALE" },
      OR: filters,
    },
    orderBy: [{ confidence: "desc" }, { lastSeenAt: "desc" }],
    take,
  });
}

export async function listAssets(
  ownerId: string,
  opts: { limit?: number; service?: string; status?: string } = {}
) {
  return prisma.discoveredAsset.findMany({
    where: {
      ownerId,
      ...(opts.service ? { service: opts.service.toLowerCase() } : {}),
      ...(opts.status ? { status: opts.status } : {}),
    },
    orderBy: [{ lastSeenAt: "desc" }, { confidence: "desc" }],
    take: Math.max(1, Math.min(opts.limit ?? 100, 500)),
  });
}

export function assetIdentity(asset: { hostname?: string | null; ip?: string | null; port: number }): string | null {
  const host = asset.hostname || asset.ip || "";
  const normalized = normalizeHostname(host);
  return normalized ? `${normalized}:${asset.port}` : null;
}

/** Convert a stored asset to the hunt engine's existing candidate contract. */
export function assetToSourceCandidate(asset: {
  id: string;
  hostname: string | null;
  ip: string | null;
  port: number;
  protocol: string | null;
  service: string | null;
  banner: string | null;
}): SourceCandidate | null {
  const host = asset.hostname || asset.ip;
  if (!host) return null;
  const protocol = asset.protocol === "https" ? "https" : "http";
  return {
    source: "ASSET",
    hostname: host,
    port: asset.port,
    url: `${protocol}://${host}:${asset.port}/`,
    serviceType: asset.service ? serviceLabel(asset.service) : undefined,
    banner: asset.banner ?? undefined,
    assetId: asset.id,
  };
}
