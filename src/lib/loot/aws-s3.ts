/**
 * Bounded read-only S3 ListObjectsV2 using recovered AWS credentials.
 * One signed GET, max 50 keys, no downloads, no mutation.
 */
import { createHash, createHmac } from "node:crypto";
import { assertPublicUrl } from "../scanners/ssrf";

const TIMEOUT_MS = 15_000;

export type S3Object = { key: string; size: number };

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function hmac(key: string | Buffer, value: string): Buffer {
  return createHmac("sha256", key).update(value).digest();
}

function decodeXml(value: string): string {
  return value
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

export async function listS3Bucket(input: {
  accessKeyId: string;
  secretAccessKey: string;
  region: string;
  bucket: string;
  endpoint?: string;
}): Promise<{ bucket: string; keys: S3Object[]; truncated: boolean; note: string }> {
  const endpoint = (input.endpoint?.trim() || `https://s3.${input.region}.amazonaws.com`).replace(/\/$/, "");
  const base = new URL(endpoint.includes("://") ? endpoint : `https://${endpoint}`);
  const url = new URL(`${base.origin}/${encodeURIComponent(input.bucket)}`);
  url.searchParams.set("list-type", "2");
  url.searchParams.set("max-keys", "50");
  const safe = await assertPublicUrl(url.toString());
  const host = safe.host;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256("");
  const canonicalQuery = [...safe.searchParams.entries()]
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
    .sort()
    .join("&");
  const canonicalHeaders = `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`;
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
  const canonicalRequest = ["GET", safe.pathname, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join("\n");
  const scope = `${dateStamp}/${input.region}/s3/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(canonicalRequest)].join("\n");
  const kDate = hmac(`AWS4${input.secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, input.region);
  const kService = hmac(kRegion, "s3");
  const kSigning = hmac(kService, "aws4_request");
  const signature = hmac(kSigning, stringToSign).toString("hex");
  const authorization = `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(safe, {
      signal: controller.signal,
      redirect: "manual",
      headers: {
        Authorization: authorization,
        "x-amz-content-sha256": payloadHash,
        "x-amz-date": amzDate,
        Accept: "application/xml",
      },
    });
    if (response.status !== 200) {
      throw new Error(`S3 ListObjectsV2 returned HTTP ${response.status}.`);
    }
    const text = (await response.text()).slice(0, 512_000);
    const keys: S3Object[] = [];
    for (const match of text.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
      const block = match[1] ?? "";
      const key = block.match(/<Key>([\s\S]*?)<\/Key>/)?.[1];
      const size = Number(block.match(/<Size>(\d+)<\/Size>/)?.[1] ?? 0);
      if (key) keys.push({ key: decodeXml(key).slice(0, 300), size: Number.isFinite(size) ? size : 0 });
      if (keys.length >= 50) break;
    }
    return {
      bucket: input.bucket,
      keys,
      truncated: /<IsTruncated>true<\/IsTruncated>/i.test(text) || keys.length >= 50,
      note: `${keys.length} key(s) listed, metadata only; no object was downloaded.`,
    };
  } finally {
    clearTimeout(timer);
  }
}
