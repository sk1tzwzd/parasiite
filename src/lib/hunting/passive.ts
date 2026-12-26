/**
 * Passive asset discovery adapters.
 *
 * These sources only read public indexes and DNS. They do not connect to the
 * target service. Every candidate is bounded and the result reports source
 * failures instead of silently treating them as "nothing exposed".
 */

import { isIP } from "node:net";
import { resolvePublicHost } from "../scanners/net-probe";
import { internetDbLookupIp } from "./internetdb";
import {
  normalizeHostname,
  serviceFromBanner,
  serviceForPort,
  type AssetCandidate,
} from "./assets";

const CT_TIMEOUT_MS = 20_000;
const CT_BODY_CAP = 3 * 1024 * 1024;
const DNS_CONCURRENCY = 5;

export type PassiveResult = {
  candidates: AssetCandidate[];
  warnings: string[];
  stats: { hostnames: number; resolved: number; indexed: number; truncated: boolean };
};

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let cursor = 0;
  async function worker() {
    while (cursor < items.length) {
      const index = cursor++;
      out[index] = await fn(items[index]!);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

/** Extract usable hostnames from crt.sh JSON rows. */
export function hostnamesFromCtRows(raw: string, domain: string, limit = 60): string[] {
  const suffix = domain.toLowerCase().replace(/^\*\./, "");
  let rows: unknown;
  try {
    rows = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(rows)) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const row of rows) {
    if (!row || typeof row !== "object") continue;
    const record = row as { name_value?: unknown; common_name?: unknown };
    const values = [record.name_value, record.common_name]
      .flatMap((v) => (typeof v === "string" ? v.split(/\r?\n/) : []));
    for (const value of values) {
      const host = normalizeHostname(value.replace(/^\*\./, ""));
      if (!host) continue;
      if (host !== suffix && !host.endsWith(`.${suffix}`)) continue;
      if (seen.has(host)) continue;
      seen.add(host);
      out.push(host);
      if (out.length >= limit) return out;
    }
  }
  return out;
}

/** Fetch certificate-name candidates. Throws only for a transport/HTTP failure. */
export async function fetchCtHostnames(
  domain: string,
  opts: { limit?: number; fetchImpl?: typeof fetch } = {}
): Promise<string[]> {
  const normalized = normalizeHostname(domain);
  if (!normalized || isIP(normalized)) return [];
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CT_TIMEOUT_MS);
  try {
    const params = new URLSearchParams({
      q: `%.${normalized}`,
      output: "json",
      exclude: "expired",
      deduplicate: "Y",
    });
    const res = await (opts.fetchImpl ?? fetch)(`https://crt.sh/?${params}`, {
      signal: controller.signal,
      headers: { Accept: "application/json", "User-Agent": "parasiite-discovery/1" },
    });
    if (!res.ok) throw new Error(`crt.sh HTTP ${res.status}`);
    const body = (await res.text()).slice(0, CT_BODY_CAP);
    return hostnamesFromCtRows(body, normalized, opts.limit ?? 60);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Discover one domain or IP from passive sources.
 *
 * CT provides hostnames (web candidates). DNS resolves them and InternetDB adds
 * any indexed service ports. The caller decides when to probe actively.
 */
export async function discoverDomainAssets(
  input: string,
  opts: {
    maxHosts?: number;
    maxCandidates?: number;
    fetchImpl?: typeof fetch;
    resolveImpl?: typeof resolvePublicHost;
    internetDbImpl?: typeof internetDbLookupIp;
  } = {}
): Promise<PassiveResult> {
  const maxHosts = Math.max(1, Math.min(opts.maxHosts ?? 40, 100));
  const maxCandidates = Math.max(1, Math.min(opts.maxCandidates ?? 250, 500));
  const base = normalizeHostname(input);
  if (!base) throw new Error("A valid public domain or IP is required.");

  const warnings: string[] = [];
  const candidates: AssetCandidate[] = [];
  const seen = new Set<string>();
  const push = (candidate: AssetCandidate) => {
    if (candidates.length >= maxCandidates) return;
    const host = candidate.hostname || candidate.ip;
    if (!host) return;
    const key = `${host}:${candidate.port}`;
    if (seen.has(key)) return;
    seen.add(key);
    candidates.push(candidate);
  };

  let hostnames: string[] = [];
  if (isIP(base)) {
    hostnames = [base];
  } else {
    push({
      hostname: base,
      port: 443,
      protocol: "https",
      service: serviceForPort(443),
      source: "CT",
      evidence: "apex domain",
    });
    try {
      hostnames = [base, ...(await fetchCtHostnames(base, { limit: maxHosts, fetchImpl: opts.fetchImpl }))];
    } catch (error) {
      warnings.push(`certificate transparency failed: ${(error as Error).message}`);
      hostnames = [base];
    }
  }
  hostnames = Array.from(new Set(hostnames.map((h) => normalizeHostname(h)).filter((h): h is string => !!h))).slice(
    0,
    maxHosts
  );

  let resolved = 0;
  let indexed = 0;
  const resolve = opts.resolveImpl ?? resolvePublicHost;
  const lookup = opts.internetDbImpl ?? internetDbLookupIp;

  await mapLimit(hostnames, DNS_CONCURRENCY, async (host) => {
    if (candidates.length >= maxCandidates) return;
    // CT names are web candidates even if they no longer resolve.
    if (!isIP(host)) {
      push({
        hostname: host,
        port: 443,
        protocol: "https",
        service: serviceForPort(443),
        source: "CT",
        evidence: "certificate transparency name",
      });
    }

    let ips: string[] = [];
    try {
      const result = await resolve(host);
      ips = result.ips.slice(0, 2);
      if (ips.length) resolved++;
    } catch {
      return;
    }

    for (const ip of ips) {
      if (candidates.length >= maxCandidates) break;
      let info: Awaited<ReturnType<typeof internetDbLookupIp>> = null;
      try {
        info = await lookup(ip);
      } catch {
        warnings.push(`internetdb failed for ${ip}`);
      }
      if (!info) continue;
      indexed++;
      const hay = [...info.tags, ...info.cpes].join(" ");
      for (const port of info.ports.slice(0, 100)) {
        push({
          hostname: isIP(host) ? undefined : host,
          ip,
          port,
          protocol: port === 443 ? "https" : "http",
          service: serviceFromBanner(port, hay),
          product: info.cpes[0],
          banner: info.tags.slice(0, 8).join(","),
          source: "INTERNETDB",
          evidence: `internetdb indexed${info.tags.length ? ` (${info.tags.slice(0, 5).join(", ")})` : ""}`,
        });
      }
    }
    // Be kind to the resolver between batches.
    if (hostnames.length > 10) await sleep(30);
  });

  return {
    candidates,
    warnings,
    stats: {
      hostnames: hostnames.length,
      resolved,
      indexed,
      truncated: candidates.length >= maxCandidates,
    },
  };
}
