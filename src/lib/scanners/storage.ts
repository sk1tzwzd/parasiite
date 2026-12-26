/**
 * Public cloud-storage listing check.
 *
 * One bounded listing request. Object bodies are never downloaded and nothing is
 * written. A successful listing proves bucket metadata exposure, not object read.
 */

import { computeRiskScore, type AnalysisResult, type FindingInput, type Severity } from "../types";
import { assertPublicUrl } from "./ssrf";

const TIMEOUT_MS = 12_000;
const MAX_BODY = 512 * 1024;
const MAX_KEYS = 20;
const UA = "PARASIITE-Scanner/1.0 (+authorized storage listing check)";

type Provider = "S3" | "GCS" | "AZURE";

type StorageTarget = {
  provider: Provider;
  bucket: string;
  endpoint: string;
  listingUrl: string;
};

type StorageListing = {
  keys: Array<{ name: string; size: number | null }>;
  truncated: boolean;
};

const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const CONTAINER = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

/** Recognize only the documented S3/GCS/Azure endpoint shapes. */
export function parseStorageUrl(raw: string): StorageTarget | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  const host = url.hostname.toLowerCase();
  const firstPath = url.pathname.split("/").filter(Boolean)[0]?.toLowerCase() ?? "";

  // Path-style S3: s3.amazonaws.com/bucket or s3.<region>.amazonaws.com/bucket
  if (/^s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/.test(host)) {
    if (!BUCKET.test(firstPath)) return null;
    const base = `${url.protocol}//${host}/${firstPath}`;
    return {
      provider: "S3",
      bucket: firstPath,
      endpoint: base,
      listingUrl: `${base}?list-type=2&max-keys=${MAX_KEYS}`,
    };
  }
  // Virtual-hosted S3: bucket.s3.amazonaws.com or bucket.s3.<region>.amazonaws.com
  const s3Host = host.match(/^([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/);
  if (s3Host) {
    const base = `${url.protocol}//${host}`;
    return {
      provider: "S3",
      bucket: s3Host[1]!,
      endpoint: base,
      listingUrl: `${base}/?list-type=2&max-keys=${MAX_KEYS}`,
    };
  }
  // GCS JSON API path: storage.googleapis.com/bucket
  if (host === "storage.googleapis.com" && BUCKET.test(firstPath)) {
    return {
      provider: "GCS",
      bucket: firstPath,
      endpoint: `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(firstPath)}`,
      listingUrl: `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(firstPath)}/o?maxResults=${MAX_KEYS}`,
    };
  }
  // Virtual-hosted GCS: bucket.storage.googleapis.com
  const gcsHost = host.match(/^([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.storage\.googleapis\.com$/);
  if (gcsHost) {
    return {
      provider: "GCS",
      bucket: gcsHost[1]!,
      endpoint: `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(gcsHost[1]!)}`,
      listingUrl: `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(gcsHost[1]!)}/o?maxResults=${MAX_KEYS}`,
    };
  }
  // Azure Blob: account.blob.core.windows.net/container
  const azureHost = host.match(/^([a-z0-9]{3,24})\.blob\.core\.windows\.net$/);
  if (azureHost && CONTAINER.test(firstPath)) {
    const base = `https://${host}/${firstPath}`;
    return {
      provider: "AZURE",
      bucket: firstPath,
      endpoint: base,
      listingUrl: `${base}?restype=container&comp=list&maxresults=${MAX_KEYS}`,
    };
  }
  return null;
}

/** Parse S3 ListBucketResult XML without a dependency. */
export function parseS3Listing(body: string): StorageListing | null {
  if (!/<ListBucketResult[\s>]/i.test(body)) return null;
  const keys: StorageListing["keys"] = [];
  for (const match of body.matchAll(/<Contents>([\s\S]*?)<\/Contents>/gi)) {
    const block = match[1] ?? "";
    const name = block.match(/<Key>([^<]+)<\/Key>/i)?.[1];
    if (!name) continue;
    const size = Number(block.match(/<Size>(\d+)<\/Size>/i)?.[1]);
    keys.push({ name: name.slice(0, 300), size: Number.isFinite(size) ? size : null });
    if (keys.length >= MAX_KEYS) break;
  }
  return { keys, truncated: /<IsTruncated>\s*true\s*<\/IsTruncated>/i.test(body) };
}

/** Parse GCS JSON object listing. */
export function parseGcsListing(body: string): StorageListing | null {
  let data: unknown;
  try {
    data = JSON.parse(body);
  } catch {
    return null;
  }
  if (!data || typeof data !== "object") return null;
  const obj = data as Record<string, unknown>;
  const items = Array.isArray(obj.items) ? obj.items : [];
  if (!Array.isArray(obj.items) && obj.kind !== "storage#objects") return null;
  const keys: StorageListing["keys"] = [];
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const row = item as Record<string, unknown>;
    if (typeof row.name !== "string") continue;
    const size = Number(row.size);
    keys.push({ name: row.name.slice(0, 300), size: Number.isFinite(size) ? size : null });
    if (keys.length >= MAX_KEYS) break;
  }
  return { keys, truncated: keys.length >= MAX_KEYS };
}

/** Parse Azure container enumeration XML. */
export function parseAzureListing(body: string): StorageListing | null {
  if (!/<EnumerationResults[\s>]/i.test(body)) return null;
  const keys: StorageListing["keys"] = [];
  for (const match of body.matchAll(/<Blob>([\s\S]*?)<\/Blob>/gi)) {
    const block = match[1] ?? "";
    const name = block.match(/<Name>([^<]+)<\/Name>/i)?.[1];
    if (!name) continue;
    const size = Number(block.match(/<Content-Length>(\d+)<\/Content-Length>/i)?.[1]);
    keys.push({ name: name.slice(0, 300), size: Number.isFinite(size) ? size : null });
    if (keys.length >= MAX_KEYS) break;
  }
  return { keys, truncated: keys.length >= MAX_KEYS };
}

function parseListing(provider: Provider, body: string): StorageListing | null {
  if (provider === "S3") return parseS3Listing(body);
  if (provider === "GCS") return parseGcsListing(body);
  return parseAzureListing(body);
}

export interface StorageScanInput {
  url: string;
  authorized: boolean;
}

export async function scanStorage({ url, authorized }: StorageScanInput): Promise<AnalysisResult> {
  if (!authorized) throw new Error("You must confirm you are authorized to check this bucket.");
  const target = parseStorageUrl(url);
  if (!target) {
    throw new Error("Use an S3, GCS or Azure Blob bucket/container URL (not a generic website URL).");
  }
  const safe = await assertPublicUrl(target.listingUrl);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let status = 0;
  let body = "";
  let location = "";
  try {
    const res = await fetch(safe.toString(), {
      redirect: "manual",
      signal: controller.signal,
      headers: { "User-Agent": UA, Accept: "application/json, application/xml, text/xml, */*" },
    });
    status = res.status;
    location = res.headers.get("location") ?? "";
    body = (await res.text().catch(() => "")).slice(0, MAX_BODY);
  } finally {
    clearTimeout(timer);
  }

  const listing = status === 200 ? parseListing(target.provider, body) : null;
  const findings: FindingInput[] = [];
  if (listing) {
    const sample = listing.keys
      .slice(0, MAX_KEYS)
      .map((key) => `- ${key.name}${key.size !== null ? ` (${key.size} bytes)` : ""}`)
      .join("\n");
    findings.push({
      title:
        listing.keys.length > 0
          ? `Public ${target.provider} bucket listing exposes ${listing.keys.length} object${listing.keys.length === 1 ? "" : "s"}`
          : `Public ${target.provider} bucket listing is readable (empty first page)`,
      severity: listing.keys.length > 0 ? "MEDIUM" : "INFO",
      category: "Cloud Storage",
      description:
        "The bucket/container allows anonymous listing. File names and sizes disclose data shape and are often enough to target a later object read. Object bodies were not downloaded, so public object read is not claimed.",
      evidence: [
        `Provider: ${target.provider}`,
        `Bucket/container: ${target.bucket}`,
        `Listing URL: ${safe.toString()}`,
        `HTTP: ${status}`,
        `Truncated: ${listing.truncated}`,
        `Objects in first page (${listing.keys.length}):`,
        sample || "(none)",
        "No object body downloaded; no write performed.",
      ].join("\n").slice(0, 3800),
      remediation:
        "Confirm the listing is intentional. Restrict list permission while leaving only required objects public, and remove backups, dumps or `.env` files from the bucket.",
      references: ["https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"],
    });
  }

  const evidence = `Storage target: ${url}
Provider: ${target.provider}
Bucket/container: ${target.bucket}
Listing URL: ${safe.toString()}
HTTP status: ${status}${location ? `\nRedirect: ${location}` : ""}
Listing signature: ${listing ? "matched" : "not matched"}
Objects listed: ${listing?.keys.length ?? 0}${listing?.truncated ? " (truncated at cap)" : ""}
Method: one GET listing request only. No object bodies downloaded, no HEAD loop, no writes.

${findings[0]?.evidence ?? `The endpoint did not return a public ${target.provider} listing. It may be private, empty, or use a different URL form.`}`;

  const riskScore = computeRiskScore(findings.map((f) => ({ severity: f.severity as Severity })));
  return {
    summary: listing
      ? `Anonymous ${target.provider} listing is enabled on ${target.bucket}; ${listing.keys.length} object name(s) were disclosed in the first page. Object contents were not fetched.`
      : `No public ${target.provider} listing was returned for ${target.bucket} (HTTP ${status}). The bucket may still allow public object reads.`,
    riskScore,
    findings,
    evidence,
  };
}
