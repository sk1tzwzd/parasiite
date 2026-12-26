/**
 * Search-engine dorking: the free (no API key) discovery layer.
 *
 * Two jobs:
 *  - find businesses in a niche when AI host guesses are not enough
 *  - find files that leak data (exposures, dumps, pastes) that a crawler
 *    will never link to
 *
 * DuckDuckGo's HTML endpoint is primary; Bing HTML is the fallback. Both
 * rate-limit, so queries are paced, retried once, and budgeted by the caller.
 * Result pages are untrusted data.
 */

import { assertPublicUrl } from "../scanners/ssrf";
import { DORK_PRESETS, presetFor, type DorkPreset } from "./dork-presets";

export { DORK_PRESETS, presetFor };
export type { DorkPreset };

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/** Minimum gap between search queries. Engines throttle aggressive clients. */
const MIN_DELAY_MS = Number(process.env.SEARCH_MIN_DELAY_MS ?? 3000);
const REQUEST_TIMEOUT_MS = 20_000;

/** Hosts that are aggregators, not assessment targets. */
const AGGREGATOR_HOSTS = [
  "amazon.", "ebay.", "etsy.", "yelp.", "tripadvisor.", "facebook.", "instagram.",
  "twitter.", "x.com", "linkedin.", "pinterest.", "youtube.", "reddit.", "wikipedia.",
  "trustpilot.", "glassdoor.", "indeed.", "crunchbase.", "g2.com", "capterra.",
];

export type DorkKind = "DISCOVERY" | "EXPOSURE" | "DATA";

export type DorkResult = {
  url: string;
  hostname: string;
  engine: "ddg" | "bing";
  query: string;
  kind: DorkKind;
  snippet?: string;
  fileType?: string;
};

/** Generic discovery dorks, used alongside any preset. */
const GENERIC_DISCOVERY = ['"{q}"', '"{q}" inurl:contact', '"{q}" -site:amazon.com -site:ebay.com'];

/** Exposure dorks run per verified host (`{host}` placeholder). */
const EXPOSURE_TEMPLATES = [
  "site:{host}",
  '"{host}" .env',
  '"{host}" "index of"',
  '"{host}" backup',
  '"{host}" "BEGIN RSA PRIVATE KEY"',
  '"{host}" config',
];

/** Generic data dorks, used for any niche. */
const GENERIC_DATA = [
  'filetype:csv "{q}"',
  'filetype:env "{q}"',
  'filetype:log "{q}"',
  'intitle:"index of" "{q}" log',
  '"{q}" "error_log"',
  'site:pastebin.com "{q}"',
  'site:rentry.co "{q}"',
];

function fill(template: string, values: Record<string, string>): string {
  return template.replace(/\{(q|host)\}/g, (_, k: string) => values[k] ?? "");
}

export function discoveryQueries(niche: string, preset?: DorkPreset | null): string[] {
  const t = [...(preset?.discovery ?? []), ...GENERIC_DISCOVERY];
  return unique(t.map((x) => fill(x, { q: niche })));
}

export function exposureQueries(hostname: string): string[] {
  return unique(EXPOSURE_TEMPLATES.map((x) => fill(x, { host: hostname })));
}

export function dataQueries(niche: string, preset?: DorkPreset | null): string[] {
  const t = [...(preset?.data ?? []), ...GENERIC_DATA];
  return unique(t.map((x) => fill(x, { q: niche })));
}

function unique(values: string[]): string[] {
  return Array.from(new Set(values.map((v) => v.replace(/\s+/g, " ").trim()).filter(Boolean)));
}

function isAggregator(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return AGGREGATOR_HOSTS.some((a) => (a.includes(".") ? h.includes(a) : h.startsWith(a + ".") || h.includes("." + a + ".")));
}

/** Normalize a result URL to {url, hostname}, dropping aggregators and junk. */
export function normalizeResult(rawUrl: string): { url: string; hostname: string } | null {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  const hostname = u.hostname.toLowerCase().replace(/^www\./, "");
  if (!/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/.test(hostname)) return null;
  if (isAggregator(hostname)) return null;
  u.hash = "";
  return { url: u.toString(), hostname };
}

function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

let lastQueryAt = 0;

/** Pace queries globally; engines block bursts even across concurrent hunts. */
async function pace() {
  const wait = MIN_DELAY_MS - (Date.now() - lastQueryAt);
  if (wait > 0) await sleep(wait);
  lastQueryAt = Date.now();
}

type RawHit = { url: string; snippet?: string; engine: "ddg" | "bing" };

function decodeDdgUrl(href: string): string | null {
  // DDG wraps results as //duckduckgo.com/l/?uddg=<encoded>&rut=…
  try {
    const u = new URL(href, "https://duckduckgo.com");
    const enc = u.searchParams.get("uddg");
    if (enc) return decodeURIComponent(enc);
    if (u.hostname === "duckduckgo.com") return null;
    return u.toString();
  } catch {
    return null;
  }
}

function decodeBingUrl(hrefRaw: string): string | null {
  try {
    // SERP hrefs are HTML-escaped (`&amp;`), which would hide the `u` param.
    const href = hrefRaw.replace(/&amp;/g, "&");
    const u = new URL(href, "https://www.bing.com");
    if (u.hostname !== "www.bing.com" && u.hostname !== "bing.com") return u.toString();
    // /ck/a?...&u=a1<base64url>
    const wrapped = u.searchParams.get("u");
    if (!wrapped) return null;
    const b64 = wrapped.replace(/^a1/, "").replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64.length % 4 ? "=".repeat(4 - (b64.length % 4)) : "";
    const decoded = Buffer.from(b64 + pad, "base64").toString("utf8");
    return /^https?:\/\//.test(decoded) ? decoded : null;
  } catch {
    return null;
  }
}

async function fetchSearch(url: string): Promise<{ status: number; body: string } | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const safe = await assertPublicUrl(url);
    const res = await fetch(safe, {
      signal: controller.signal,
      redirect: "follow",
      headers: {
        "User-Agent": UA,
        Accept: "text/html,application/xhtml+xml",
        "Accept-Language": "en-GB,en;q=0.9",
      },
    });
    return { status: res.status, body: (await res.text().catch(() => "")).slice(0, 400_000) };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function parseDdgHtml(html: string): RawHit[] {
  const out: RawHit[] = [];
  const re = /<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html))) {
    const url = decodeDdgUrl(m[1]!);
    if (url) out.push({ url, snippet: stripTags(m[2] ?? "").slice(0, 240), engine: "ddg" });
    if (out.length >= 40) break;
  }
  return out;
}

function parseBingHtml(html: string): RawHit[] {
  const out: RawHit[] = [];
  // Modern Bing SERP: each result is <li class="b_algo"> and carries a single
  // `a.tilk` anchor (aria-label = hostname) whose href is a /ck/a redirect.
  const chunks = html.split(/<li class="b_algo"/i).slice(1);
  for (const chunk of chunks) {
    if (out.length >= 40) break;
    const anchor = chunk.match(/<a[^>]+class="[^"]*tilk[^"]*"[^>]*>/i)?.[0];
    if (!anchor) continue;
    const href = anchor.match(/href="([^"]+)"/i)?.[1];
    if (!href) continue;
    const url = decodeBingUrl(href);
    if (!url) continue;
    const label = anchor.match(/aria-label="([^"]{2,120})"/i)?.[1];
    out.push({ url, snippet: stripTags(label ?? "").slice(0, 240), engine: "bing" });
  }
  return out;
}

function stripTags(html: string): string {
  return html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
}

function blocked(status: number, body: string): boolean {
  if (status === 202 || status === 429) return true;
  return /anomaly-modal|If this persists|unusual traffic|CAPTCHA/i.test(body);
}

async function ddg(query: string): Promise<RawHit[]> {
  await pace();
  const res = await fetchSearch(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(query)}`);
  if (!res || blocked(res.status, res.body)) return [];
  return parseDdgHtml(res.body);
}

async function bing(query: string): Promise<RawHit[]> {
  await pace();
  const res = await fetchSearch(`https://www.bing.com/search?q=${encodeURIComponent(query)}&count=30&setlang=en`);
  if (!res || blocked(res.status, res.body)) return [];
  return parseBingHtml(res.body);
}

/** Optional API-backed search providers (key-gated). */
async function braveApi(query: string): Promise<RawHit[]> {
  const key = process.env.BRAVE_SEARCH_API_KEY?.trim();
  if (!key) return [];
  try {
    const res = await fetch(`https://api.search.brave.com/res/v1/web/search?q=${encodeURIComponent(query)}&count=20`, {
      headers: { Accept: "application/json", "X-Subscription-Token": key },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!res.ok) return [];
    const j = (await res.json().catch(() => ({}))) as { web?: { results?: Array<{ url?: string; title?: string; description?: string }> } };
    return (j.web?.results ?? [])
      .filter((r) => typeof r.url === "string")
      .map((r) => ({ url: r.url!, snippet: (r.title ?? r.description ?? "").slice(0, 240), engine: "bing" as const }));
  } catch { return []; }
}

async function serperApi(query: string): Promise<RawHit[]> {
  const key = process.env.SERPER_API_KEY?.trim();
  if (!key) return [];
  try {
    const res = await fetch("https://google.serper.dev/search", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-KEY": key },
      body: JSON.stringify({ q: query, num: 20 }),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!res.ok) return [];
    const j = (await res.json().catch(() => ({}))) as { organic?: Array<{ link?: string; title?: string; snippet?: string }> };
    return (j.organic ?? [])
      .filter((r) => typeof r.link === "string")
      .map((r) => ({ url: r.link!, snippet: (r.title ?? r.snippet ?? "").slice(0, 240), engine: "bing" as const }));
  } catch { return []; }
}

/**
 * Run one query. Optional API providers (Brave/Serper) first when configured,
 * then Bing HTML (DDG walls datacenter IPs), DDG the fallback. Never throws.
 */
export async function search(query: string): Promise<RawHit[]> {
  if (process.env.BRAVE_SEARCH_API_KEY?.trim()) {
    const hits = await braveApi(query).catch(() => []);
    if (hits.length) return hits;
  }
  if (process.env.SERPER_API_KEY?.trim()) {
    const hits = await serperApi(query).catch(() => []);
    if (hits.length) return hits;
  }
  const configured = (process.env.SEARCH_ENGINE ?? "auto").toLowerCase();
  const order: Array<() => Promise<RawHit[]>> =
    configured === "ddg" ? [() => ddg(query)]
    : configured === "bing" ? [() => bing(query)]
    : [() => bing(query), () => ddg(query)];

  for (const engine of order) {
    const hits = await engine().catch(() => []);
    if (hits.length) return hits;
  }
  return [];
}

/** Search and normalize in one step, deduped, with the query recorded. */
export async function dork(
  query: string,
  kind: DorkKind,
  opts: { limit?: number; fileType?: string } = {}
): Promise<DorkResult[]> {
  const hits = await search(query);
  const out: DorkResult[] = [];
  const seen = new Set<string>();
  const limit = opts.limit ?? 25;
  for (const h of hits) {
    const n = normalizeResult(h.url);
    if (!n || seen.has(n.url)) continue;
    seen.add(n.url);
    out.push({
      url: n.url,
      hostname: n.hostname,
      engine: h.engine,
      query,
      kind,
      snippet: h.snippet,
      fileType: opts.fileType,
    });
    if (out.length >= limit) break;
  }
  return out;
}

/** Guess a file type from a URL path (extension or query). */
export function fileTypeOf(url: string): string | undefined {
  const m = url.match(/\.([a-z0-9]{1,5})(?:$|[?#])/i);
  return m?.[1]?.toLowerCase();
}