/**
 * Shodan discovery source (search API, minified response parsing).
 *
 * Activated by SHODAN_API_KEY. Queries come from the preset's
 * sourceQueries.shodan (curated, high-precision — e.g. unauthenticated MongoDB
 * banner filters) plus a generic title query for the niche keywords. Results
 * are cached in-process to conserve query credits.
 */

import type { DorkPreset } from "./dork-presets";

const BASE = "https://api.shodan.io";
const TIMEOUT_MS = 40_000;
const CACHE_TTL_MS = 45 * 60_000;
const MAX_QUERIES_PER_RUN = Math.max(1, Math.min(Number(process.env.SHODAN_MAX_QUERIES_PER_RUN ?? 2) || 2, 5));
/** Pages per query (100 hosts/page). Default 3 = up to 300 hosts per query. */
export const SHODAN_MAX_PAGES = Math.max(1, Math.min(Number(process.env.SHODAN_PAGES ?? 3) || 3, 5));

export type ShodanHit = { hostname: string; ip?: string; port?: number; title?: string; product?: string };

const cache = new Map<string, { at: number; hits: ShodanHit[] }>();

export function shodanConfigured(): boolean {
  return Boolean(process.env.SHODAN_API_KEY?.trim());
}

/** Queries for one hunt: preset source query first, then a title query for the niche. */
export function shodanQueries(niche: string, preset: DorkPreset | null): string[] {
  const out: string[] = [];
  const presetQuery = preset?.sourceQueries?.shodan;
  if (presetQuery) out.push(presetQuery);
  if (niche && niche !== "(targeted)") out.push(`http.title:"${niche.replace(/["\\]/g, " ").slice(0, 80)}"`);
  return [...new Set(out)].slice(0, MAX_QUERIES_PER_RUN);
}

type ShodanMatch = {
  ip_str?: string;
  port?: number;
  hostnames?: string[];
  http?: { title?: string };
  product?: string;
};

function validHost(v: string | undefined): string | null {
  if (!v) return null;
  const s = v.trim().toLowerCase();
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) return s;
  if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(s)) return s.replace(/^www\./, "");
  return null;
}

/** One Shodan search page (100 results). Never throws; returns [] on error. */
export async function shodanSearch(query: string, page = 1): Promise<ShodanHit[]> {
  const key = process.env.SHODAN_API_KEY?.trim();
  if (!key) return [];
  const cacheKey = `${query}|${page}`;
  const cached = cache.get(cacheKey);
  if (cached && Date.now() - cached.at < CACHE_TTL_MS) return cached.hits;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const url = `${BASE}/shodan/host/search?key=${encodeURIComponent(key)}&query=${encodeURIComponent(query)}&page=${page}`;
    const res = await fetch(url, { signal: controller.signal, headers: { Accept: "application/json" } });
    if (!res.ok) return [];
    const body = (await res.json().catch(() => ({}))) as { matches?: ShodanMatch[] };
    const hits: ShodanHit[] = [];
    const seen = new Set<string>();
    for (const m of body.matches ?? []) {
      const ip = validHost(m.ip_str) ?? undefined;
      const hostFromNames = (m.hostnames ?? []).map((h) => validHost(h)).find(Boolean) ?? null;
      const hostname = hostFromNames ?? ip ?? null;
      if (!hostname) continue;
      const port = typeof m.port === "number" && m.port > 0 && m.port < 65_536 ? m.port : undefined;
      const dedupeKey = `${hostname}:${port ?? ""}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      hits.push({ hostname, ip, port, title: m.http?.title?.slice(0, 200), product: m.product?.slice(0, 120) });
    }
    cache.set(cacheKey, { at: Date.now(), hits });
    return hits;
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
  }
}
