/**
 * In-memory login lockout / rate limit for PARASIITE console auth.
 * Single-container deploy — resets on process restart (acceptable; protects online guessing).
 */

const MAX_FAILS = 5;
const WINDOW_MS = 15 * 60 * 1000;
const LOCK_MS = 15 * 60 * 1000;

type Bucket = {
  fails: number;
  windowStartedAt: number;
  lockedUntil: number | null;
};

const byKey = new Map<string, Bucket>();

function now() {
  return Date.now();
}

function getBucket(key: string): Bucket {
  let b = byKey.get(key);
  if (!b) {
    b = { fails: 0, windowStartedAt: now(), lockedUntil: null };
    byKey.set(key, b);
  }
  return b;
}

function prune(b: Bucket) {
  const t = now();
  if (b.lockedUntil && t >= b.lockedUntil) {
    b.lockedUntil = null;
    b.fails = 0;
    b.windowStartedAt = t;
  } else if (!b.lockedUntil && t - b.windowStartedAt > WINDOW_MS) {
    b.fails = 0;
    b.windowStartedAt = t;
  }
}

export function clientIpFromRequest(req: Request): string {
  const xf = req.headers.get("x-forwarded-for");
  if (xf) return xf.split(",")[0]!.trim().slice(0, 64);
  const real = req.headers.get("x-real-ip");
  if (real) return real.trim().slice(0, 64);
  return "unknown";
}

export type LockoutStatus =
  | { ok: true }
  | { ok: false; retryAfterSec: number; message: string };

export function checkLoginAllowed(email: string, ip: string): LockoutStatus {
  const keys = [`email:${email.toLowerCase()}`, `ip:${ip}`];
  let worstWait = 0;
  for (const key of keys) {
    const b = getBucket(key);
    prune(b);
    if (b.lockedUntil && now() < b.lockedUntil) {
      worstWait = Math.max(worstWait, Math.ceil((b.lockedUntil - now()) / 1000));
    }
  }
  if (worstWait > 0) {
    return {
      ok: false,
      retryAfterSec: worstWait,
      message: `Too many failed sign-in attempts. Try again in ${Math.ceil(worstWait / 60)} minute(s).`,
    };
  }
  return { ok: true };
}

export function recordLoginFailure(email: string, ip: string): LockoutStatus {
  const keys = [`email:${email.toLowerCase()}`, `ip:${ip}`];
  let locked = false;
  let retryAfterSec = 0;

  for (const key of keys) {
    const b = getBucket(key);
    prune(b);
    b.fails += 1;
    if (b.fails >= MAX_FAILS) {
      b.lockedUntil = now() + LOCK_MS;
      locked = true;
      retryAfterSec = Math.max(retryAfterSec, Math.ceil(LOCK_MS / 1000));
    }
  }

  if (locked) {
    return {
      ok: false,
      retryAfterSec,
      message: `Account temporarily locked after ${MAX_FAILS} failed attempts. Try again in ${Math.ceil(retryAfterSec / 60)} minute(s).`,
    };
  }
  return { ok: true };
}

export function recordLoginSuccess(email: string, ip: string) {
  byKey.delete(`email:${email.toLowerCase()}`);
  // Do not fully clear IP bucket — slow credential stuffing across accounts
  const ipKey = `ip:${ip}`;
  const b = byKey.get(ipKey);
  if (b) {
    b.fails = Math.max(0, b.fails - 1);
  }
}

/** Test helpers */
export function _resetLoginLockoutForTests() {
  byKey.clear();
}
