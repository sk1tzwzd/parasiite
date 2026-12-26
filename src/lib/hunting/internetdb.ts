/**
 * Shodan InternetDB — the free, key-less substitute for Shodan search.
 *
 * It cannot search, but for a known host it returns that host's open ports,
 * products and known vulns from Shodan's index. That is exactly what the
 * discovery pipeline needs to decide whether a candidate is worth a port
 * sweep or an AI-infra scan, at zero API cost.
 */

import { resolvePublicHost } from "../scanners/net-probe";
import { AI_INFRA_PORTS } from "./discover";

const TIMEOUT_MS = 8_000;
const TTL_MS = 6 * 60 * 60_000;
const MAX_ENTRIES = 2_000;

export type InternetDbInfo = {
  ip: string;
  ports: number[];
  hostnames: string[];
  tags: string[];
  vulns: string[];
  /** Ports from our AI/GPU list that Shodan has seen open. */
  aiPorts: number[];
  cpes: string[];
};

const cache = new Map<string, { at: number; value: InternetDbInfo | null }>();

function remember(host: string, value: InternetDbInfo | null) {
  if (cache.size > MAX_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (oldest) cache.delete(oldest);
  }
  cache.set(host, { at: Date.now(), value });
}

/**
 * Look up one host. Returns null when unresolved, private, or not indexed.
 * Never throws.
 */
export async function internetDbLookup(host: string): Promise<InternetDbInfo | null> {
  const key = host.toLowerCase();
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < TTL_MS) return hit.value;

  try {
    const { ips } = await resolvePublicHost(key);
    const ip = ips[0];
    if (!ip) {
      remember(key, null);
      return null;
    }
    const value = await internetDbLookupIp(ip);
    remember(key, value);
    return value;
  } catch {
    remember(key, null);
    return null;
  }
}

/**
 * Look up a known public IP. InternetDB is free and does not consume Shodan
 * search credits. Returns every indexed port, or null when the IP is not known.
 */
export async function internetDbLookupIp(ip: string): Promise<InternetDbInfo | null> {
  const key = ip.toLowerCase();
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < TTL_MS) return hit.value;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(key)}`, {
      signal: controller.signal,
      headers: { Accept: "application/json", "User-Agent": "parasiite-hunt/1" },
    });
    // 404 = not indexed, which is a normal answer.
    if (res.status !== 200) {
      remember(key, null);
      return null;
    }
    const data = (await res.json().catch(() => null)) as
      | { ports?: number[]; hostnames?: string[]; tags?: string[]; vulns?: string[]; cpes?: string[] }
      | null;
    if (!data) {
      remember(key, null);
      return null;
    }
    const ports = Array.isArray(data.ports) ? data.ports.filter((p) => Number.isInteger(p)) : [];
    const value: InternetDbInfo = {
      ip: key,
      ports,
      hostnames: Array.isArray(data.hostnames) ? data.hostnames.slice(0, 20) : [],
      tags: Array.isArray(data.tags) ? data.tags.slice(0, 20) : [],
      vulns: Array.isArray(data.vulns) ? data.vulns.slice(0, 50) : [],
      aiPorts: ports.filter((p) => (AI_INFRA_PORTS as readonly number[]).includes(p)),
      cpes: Array.isArray(data.cpes) ? data.cpes.slice(0, 20) : [],
    };
    remember(key, value);
    return value;
  } catch {
    remember(key, null);
    return null;
  } finally {
    clearTimeout(timer);
  }
}
