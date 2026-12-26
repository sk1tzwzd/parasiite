/**
 * Simple in-memory sliding-window rate limiter.
 * Fine for a single-container deploy; replace with Redis for multi-instance.
 */

type Bucket = { timestamps: number[] };

const buckets = new Map<string, Bucket>();

const MAX_KEYS = 20_000;

function prune(now: number) {
  if (buckets.size < MAX_KEYS) return;
  for (const [key, bucket] of buckets) {
    bucket.timestamps = bucket.timestamps.filter((t) => now - t < 60_000);
    if (bucket.timestamps.length === 0) buckets.delete(key);
  }
  // Hard cap: drop oldest keys if still oversized
  if (buckets.size >= MAX_KEYS) {
    const keys = Array.from(buckets.keys()).slice(0, Math.floor(MAX_KEYS / 4));
    for (const k of keys) buckets.delete(k);
  }
}

export type RateLimitResult = {
  ok: boolean;
  remaining: number;
  retryAfterSec: number;
  limit: number;
};

export function rateLimit(
  key: string,
  limit: number,
  windowMs: number
): RateLimitResult {
  const now = Date.now();
  prune(now);

  let bucket = buckets.get(key);
  if (!bucket) {
    bucket = { timestamps: [] };
    buckets.set(key, bucket);
  }

  bucket.timestamps = bucket.timestamps.filter((t) => now - t < windowMs);
  if (bucket.timestamps.length >= limit) {
    const oldest = bucket.timestamps[0] ?? now;
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    return { ok: false, remaining: 0, retryAfterSec, limit };
  }

  bucket.timestamps.push(now);
  return {
    ok: true,
    remaining: Math.max(0, limit - bucket.timestamps.length),
    retryAfterSec: 0,
    limit,
  };
}

export function clientIp(req: Request): string {
  const xf = req.headers.get("x-forwarded-for");
  if (xf) {
    const first = xf.split(",")[0]?.trim();
    if (first) return first.slice(0, 64);
  }
  const real = req.headers.get("x-real-ip")?.trim();
  if (real) return real.slice(0, 64);
  return "unknown";
}

/** Route-specific budgets (per IP unless noted). */
export const RATE_BUDGETS = {
  /**
   * Site-wide edge burst (marketing + app + API). Short window sized so a rapid
   * flood / DDoS probe still hits 429 before cloud bills spike, while a normal
   * page load (HTML doc + its on-mount API fan-out) and quick navigations pass.
   * A single dashboard mount can legitimately fire ~10 requests, and Next
   * prefetches links on hover, so 12/3s was far too tight for interactive use.
   */
  edgeBurst: { limit: 60, windowMs: 3_000 },
  /** Site-wide sustained ceiling per IP across all routes */
  edge: { limit: 900, windowMs: 60_000 },
  /** Short-window burst ceiling per IP on /api — first line of anti-flood defense */
  burst: { limit: 100, windowMs: 10_000 },
  /** Login brute-force protection */
  login: { limit: 8, windowMs: 60_000 },
  /** Expensive scan + Claude */
  scans: { limit: 20, windowMs: 60_000 },
  /** Chat / assistant Claude calls */
  ai: { limit: 30, windowMs: 60_000 },
  /** Manual "check for new alerts" / re-scan trigger */
  monitor: { limit: 6, windowMs: 60_000 },
  /** Lead finder (multi-API + optional Claude qualification) */
  leadgen: { limit: 6, windowMs: 60_000 },
  /** General authenticated API (polling + interactive fetches) */
  api: { limit: 400, windowMs: 60_000 },
  /** Global per-IP ceiling across all /api */
  global: { limit: 600, windowMs: 60_000 },
} as const;
