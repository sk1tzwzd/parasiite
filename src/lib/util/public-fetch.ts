/**
 * Public HTTP fetch with manual redirects, per-hop SSRF validation and a hard
 * byte cap enforced while streaming. Used by file grabs and Git object reads.
 */
import { assertPublicUrl } from "../scanners/ssrf";

const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_REDIRECTS = 5;

type PublicFetchOptions = {
  maxBytes: number;
  timeoutMs?: number;
  headers?: Record<string, string>;
};

async function readBounded(response: Response, maxBytes: number): Promise<Buffer | null> {
  if (!response.body) {
    const buffer = Buffer.from(await response.arrayBuffer());
    return buffer.length > maxBytes ? null : buffer;
  }
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > maxBytes) {
        await reader.cancel().catch(() => null);
        return null;
      }
      chunks.push(Buffer.from(value));
    }
  } catch {
    return null;
  }
  return Buffer.concat(chunks, total);
}

export async function fetchPublicBuffer(
  rawUrl: string,
  options: PublicFetchOptions,
): Promise<{ buffer: Buffer; url: string; status: number; contentType: string } | null> {
  let current: URL;
  try {
    current = new URL(rawUrl);
  } catch {
    return null;
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const headers = {
    "User-Agent":
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    Accept: "*/*",
    ...options.headers,
  };

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const safe = await assertPublicUrl(current.toString());
      const response = await fetch(safe, {
        signal: controller.signal,
        redirect: "manual",
        headers,
      });
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        if (!location) return null;
        current = new URL(location, safe);
        continue;
      }
      if (!response.ok) return null;
      const declared = Number(response.headers.get("content-length") ?? 0);
      if (Number.isFinite(declared) && declared > options.maxBytes) return null;
      const buffer = await readBounded(response, options.maxBytes);
      if (!buffer) return null;
      return {
        buffer,
        url: response.url || safe.toString(),
        status: response.status,
        contentType: response.headers.get("content-type") ?? "",
      };
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
  return null;
}
