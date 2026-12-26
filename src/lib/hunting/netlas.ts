/**
 * Netlas.io discovery source.
 *
 * Netlas is a Shodan-class internet index (ports, banners, titles, certs).
 * This module turns a niche (plus optional per-preset queries) into candidate
 * hostnames for hunts. The API key is optional: without NETLAS_API_KEY the
 * source is simply skipped. Queries per run are capped and results cached
 * in-process for a short TTL so schedules stay inside the plan's daily quota.
 *
 * The responses index returns at most 20 items per request; larger sizes are
 * fetched with the `start` offset and merged.
 */

import { isIP } from "node:net";
import type { DorkPreset } from "./dork-presets";

const NETLAS_BASE = "https://app.netlas.io/api";
const TIMEOUT_MS = 20_000;
const PAGE_SIZE = 20;
const MAX_QUERIES_PER_RUN = 8;
const CACHE_TTL_MS = 30 * 60_000;
const MAX_HITS_PER_QUERY = Math.max(20, Math.min(Number(process.env.NETLAS_MAX_HITS_PER_QUERY ?? 120) || 120, 200));

export type NetlasHit = { hostname: string; ip?: string; title?: string; port?: number };

const cache = new Map<string, { at: number; hits: NetlasHit[] }>();

export function netlasConfigured(): boolean {
  return Boolean(process.env.NETLAS_API_KEY?.trim());
}

/** Queries for one hunt: preset templates first, then generic title/host matches. */
export function netlasQueries(niche: string, preset: DorkPreset | null): string[] {
  const out: string[] = [];
  for (const t of preset?.netlas ?? []) out.push(t.replace(/\{q\}/g, niche));
  if (niche && niche !== "(targeted)") {
    out.push(`http.title:"${niche}"`);
    out.push(`host:*${niche.replace(/\s+/g, "")}*`);
  }
  return [...new Set(out)].slice(0, MAX_QUERIES_PER_RUN);
}

type NetlasItem = {
  data?: {
    host?: string;
    domain?: string;
    ip?: string;
    port?: number;
    http?: { title?: string };
    target?: { hostname?: string; domain?: string };
    uri?: string;
  };
  highlight?: { host?: string; domain?: string };
};

/** Hostnames (with a letter TLD) and IPv4/IPv6 addresses are both valid hosts. */
function validHost(value: string): string | null {
  const v = value.trim().toLowerCase();
  if (!v) return null;
  if (isIP(v)) return v;
  if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(v)) return v;
  return null;
}

function extractHost(item: NetlasItem): string | null {
  const candidates = [
    item.data?.host,
    item.data?.domain,
    item.highlight?.host,
    item.highlight?.domain,
    item.data?.target?.hostname,
    item.data?.target?.domain,
  ];
  for (const c of candidates) {
    const host = c ? validHost(c) : null;
    if (host) return host;
  }
  if (item.data?.uri) {
    try {
      // raw_tcp://ip:port URIs parse too: the hostname is what we want.
      const u = new URL(item.data.uri);
      const host = validHost(u.hostname.replace(/^\[|\]$/g, ""));
      if (host) return host;
    } catch {
      /* not a URL */
    }
  }
  return null;
}

function hitsFromItems(items: NetlasItem[], hits: NetlasHit[], seen: Set<string>): void {
  for (const item of items) {
    const hostname = extractHost(item);
    if (!hostname) continue;
    // Skip the big shared platforms: hunts target the smaller properties.
    if (/^(www\.)?(cloudflare\.com|github\.com|microsoft\.com)$/.test(hostname)) continue;
    let port = typeof item.data?.port === "number" ? item.data.port : undefined;
    if (!port && item.data?.uri) {
      try {
        const u = new URL(item.data.uri);
        if (u.port) port = Number(u.port);
      } catch {
        /* not a URL */
      }
    }
    if (port !== undefined && (port < 1 || port > 65_535)) port = undefined;
    const key = `${hostname}:${port ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    hits.push({
      hostname,
      ip: item.data?.ip,
      title: item.data?.http?.title,
      port,
    });
  }
}

/** Run one Netlas query (paginated). Never throws; returns [] on error. */
export async function netlasSearch(query: string, size = MAX_HITS_PER_QUERY): Promise<NetlasHit[]> {
  const key = process.env.NETLAS_API_KEY?.trim();
  if (!key) return [];
  const want = Math.max(1, Math.min(size, MAX_HITS_PER_QUERY));
  const cacheKey = `${query}|${want}`;
  const cached = cache.get(cacheKey);
  if (cached && Date.now() - cached.at < CACHE_TTL_MS) return cached.hits;

  const hits: NetlasHit[] = [];
  const seen = new Set<string>();
  for (let start = 0; start < want; start += PAGE_SIZE) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const url = `${NETLAS_BASE}/responses/?q=${encodeURIComponent(query)}&size=${PAGE_SIZE}&start=${start}`;
      const res = await fetch(url, {
        signal: controller.signal,
        headers: { "X-API-Key": key, Accept: "application/json" },
      });
      if (!res.ok) break;
      const body = (await res.json().catch(() => ({}))) as { items?: NetlasItem[] };
      const items = body.items ?? [];
      if (!items.length) break;
      hitsFromItems(items, hits, seen);
      if (items.length < PAGE_SIZE) break;
    } catch {
      break;
    } finally {
      clearTimeout(timer);
    }
  }
  if (hits.length) cache.set(cacheKey, { at: Date.now(), hits });
  return hits;
}
