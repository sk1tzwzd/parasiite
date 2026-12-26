import { ProxyAgent, type Dispatcher } from "undici";

/** Polite pacing applied between outbound requests when rate limiting is on. */
export const RATE_LIMIT_DELAY_MS = 400;

const MAX_HEADERS = 20;
const MAX_PROXIES = 200;

/** Headers we never let a user override (host/UA integrity + safety). */
const BLOCKED_HEADER_NAMES = new Set(["host", "content-length", "connection"]);

export type NetOptions = {
  /** Extra request headers (e.g. Authorization: Bearer … for authenticated scans). */
  headers?: Record<string, string>;
  /** When true, pace requests + lower tool concurrency to avoid bans. */
  rateLimit?: boolean;
  /** Normalized proxy URLs to rotate through. */
  proxies?: string[];
};

export type NetContext = {
  headers: Record<string, string>;
  delayMs: number;
  proxies: string[];
  httpProxies: string[];
  _agents: Map<string, ProxyAgent>;
  _rr: { i: number };
};

/** Parse a textarea of "Name: Value" lines into a header map. */
export function parseHeaderLines(text?: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!text) return out;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const name = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim();
    if (!name || !value) continue;
    if (!/^[A-Za-z0-9-]{1,64}$/.test(name)) continue;
    if (BLOCKED_HEADER_NAMES.has(name.toLowerCase())) continue;
    // Strip control chars from value to avoid header injection.
    out[name] = value.replace(/[\r\n\0]/g, "").slice(0, 1000);
    if (Object.keys(out).length >= MAX_HEADERS) break;
  }
  return out;
}

/** Normalize a single proxy line to a URL string, or null if unusable. */
export function normalizeProxy(raw: string): string | null {
  let s = raw.trim();
  if (!s || s.startsWith("#")) return null;
  if (!/^[a-z0-9]+:\/\//i.test(s)) s = `http://${s}`;
  try {
    const u = new URL(s);
    if (!/^(https?|socks[45]?):$/.test(u.protocol)) return null;
    if (!u.hostname) return null;
    return u.toString();
  } catch {
    return null;
  }
}

/** Parse a textarea of proxies (one per line). */
export function parseProxyLines(text?: string | null): string[] {
  if (!text) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of text.split(/\r?\n/)) {
    const p = normalizeProxy(raw);
    if (p && !seen.has(p)) {
      seen.add(p);
      out.push(p);
      if (out.length >= MAX_PROXIES) break;
    }
  }
  return out;
}

export function createNetContext(opts?: NetOptions): NetContext {
  const proxies = opts?.proxies ?? [];
  return {
    headers: opts?.headers ?? {},
    delayMs: opts?.rateLimit ? RATE_LIMIT_DELAY_MS : 0,
    proxies,
    // undici ProxyAgent only handles http(s); socks are reserved for the tool sidecar.
    httpProxies: proxies.filter((p) => /^https?:/i.test(p)),
    _agents: new Map(),
    _rr: { i: 0 },
  };
}

/** Await the rate-limit delay (no-op when disabled). */
export function pace(ctx: NetContext | undefined): Promise<void> {
  if (!ctx || ctx.delayMs <= 0) return Promise.resolve();
  return new Promise((r) => setTimeout(r, ctx.delayMs));
}

/** Round-robin proxy dispatcher for Node fetch, or undefined when none set. */
export function nextDispatcher(ctx: NetContext | undefined): Dispatcher | undefined {
  if (!ctx || ctx.httpProxies.length === 0) return undefined;
  const proxy = ctx.httpProxies[ctx._rr.i % ctx.httpProxies.length]!;
  ctx._rr.i++;
  let agent = ctx._agents.get(proxy);
  if (!agent) {
    agent = new ProxyAgent({ uri: proxy });
    ctx._agents.set(proxy, agent);
  }
  return agent;
}

/** Pick one proxy to hand to the Nuclei/SQLMap sidecar (round-robin). */
export function pickProxy(ctx: NetContext | undefined): string | undefined {
  if (!ctx || ctx.proxies.length === 0) return undefined;
  const proxy = ctx.proxies[ctx._rr.i % ctx.proxies.length]!;
  ctx._rr.i++;
  return proxy;
}

type FetchInit = RequestInit & { dispatcher?: Dispatcher };

/**
 * Merge the scan's custom headers and a rotating proxy dispatcher into a fetch
 * init. Custom headers take precedence over base headers.
 */
export function withNet(ctx: NetContext | undefined, init: RequestInit = {}): RequestInit {
  if (!ctx) return init;
  const merged: FetchInit = { ...init };
  const headers = new Headers(init.headers as HeadersInit | undefined);
  for (const [k, v] of Object.entries(ctx.headers)) headers.set(k, v);
  merged.headers = headers;
  const dispatcher = nextDispatcher(ctx);
  if (dispatcher) merged.dispatcher = dispatcher;
  return merged as RequestInit;
}

/** Free proxy agent sockets once a scan is finished. */
export async function closeNetContext(ctx: NetContext | undefined): Promise<void> {
  if (!ctx) return;
  for (const agent of ctx._agents.values()) {
    await agent.close().catch(() => {});
  }
  ctx._agents.clear();
}
