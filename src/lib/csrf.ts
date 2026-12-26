import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/** Double-submit CSRF cookie + form/body token for public POST endpoints. */
export const CSRF_COOKIE = "parasiite_csrf";

function secret(): string {
  return (
    process.env.CSRF_SECRET ||
    process.env.AUTH_SECRET ||
    "parasiite-csrf-dev-only"
  );
}

/** Issue a fresh CSRF token (plain value for the form + signed cookie value). */
export function issueCsrfToken(): { token: string; cookieValue: string } {
  const token = randomBytes(24).toString("base64url");
  const sig = createHmac("sha256", secret()).update(token).digest("base64url");
  return { token, cookieValue: `${token}.${sig}` };
}

export function verifyCsrfToken(cookieValue: string | undefined, submitted: string | undefined): boolean {
  if (!cookieValue || !submitted) return false;
  const [token, sig] = cookieValue.split(".");
  if (!token || !sig) return false;
  if (token !== submitted) return false;
  const expected = createHmac("sha256", secret()).update(token).digest("base64url");
  try {
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    return a.length === b.length && timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

/** Reject cross-site POSTs; allow same-origin and non-browser clients with no Origin. */
export function assertSameOrigin(req: Request): boolean {
  const origin = req.headers.get("origin");
  if (!origin) return true; // same-origin form navigations / curl
  try {
    const o = new URL(origin);
    const host = req.headers.get("x-forwarded-host") || req.headers.get("host") || "";
    const proto = (req.headers.get("x-forwarded-proto") || "https").split(",")[0]!.trim();
    const expected = new URL(`${proto}://${host.split(",")[0]!.trim()}`);
    return o.hostname === expected.hostname;
  } catch {
    return false;
  }
}
