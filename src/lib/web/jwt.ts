/** Offline JWT inspection: claims, expiry, alg=none and weak HMAC secrets. */
import { createHmac, timingSafeEqual } from "node:crypto";

const COMMON_SECRETS = ["secret", "changeme", "password", "jwt", "test", "dev", "supersecret", "your-256-bit-secret"];

function decodePart(part: string): Record<string, unknown> | null {
  try {
    const text = Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    const value = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
  } catch {
    return null;
  }
}

export function inspectJwt(token: string): {
  alg: string;
  claims: Record<string, unknown>;
  expired: boolean;
  expiresAt: string | null;
  weakSecret: string | null;
  signatureValid: boolean | null;
  issues: string[];
} {
  const trimmed = token.trim();
  if (trimmed.length > 16_384) throw new Error("JWT is too large.");
  const parts = trimmed.split(".");
  if (parts.length !== 3) throw new Error("Not a compact JWT.");
  const header = decodePart(parts[0]!);
  const claims = decodePart(parts[1]!);
  if (!header || !claims) throw new Error("JWT header or payload is not valid base64url JSON.");
  const alg = String(header.alg ?? "none");
  const issues: string[] = [];
  if (alg.toLowerCase() === "none") issues.push("alg=none: the token is unsigned; verify the target accepts it.");
  if (alg.startsWith("RS") || alg.startsWith("ES")) issues.push(`${alg} signature is not verified offline.`);
  const exp = typeof claims.exp === "number" ? claims.exp : null;
  const expiresAt = exp ? new Date(exp * 1000).toISOString() : null;
  const expired = exp ? exp * 1000 < Date.now() : false;
  if (!exp) issues.push("No exp claim: the token may never expire.");
  else if (expired) issues.push(`Expired at ${expiresAt}.`);
  else if (exp * 1000 - Date.now() > 30 * 24 * 60 * 60_000) issues.push("Lifetime exceeds 30 days.");

  let weakSecret: string | null = null;
  let signatureValid: boolean | null = null;
  if (/^HS(256|384|512)$/i.test(alg)) {
    const digest = `sha${alg.slice(2)}`;
    const expectedLength = Buffer.from(parts[2]!.replace(/-/g, "+").replace(/_/g, "/"), "base64").length;
    for (const secret of COMMON_SECRETS) {
      const signature = createHmac(digest, secret).update(`${parts[0]}.${parts[1]}`).digest();
      const actual = Buffer.from(parts[2]!.replace(/-/g, "+").replace(/_/g, "/"), "base64");
      if (actual.length === expectedLength && actual.length === signature.length && timingSafeEqual(actual, signature)) {
        weakSecret = secret;
        signatureValid = true;
        issues.push(`HS${alg.slice(2)} signature uses a common secret ("${secret}").`);
        break;
      }
    }
    if (weakSecret === null) signatureValid = false;
  }

  return {
    alg,
    claims: {
      iss: claims.iss ?? null,
      aud: claims.aud ?? null,
      sub: claims.sub ?? null,
      exp: exp ?? null,
      iat: claims.iat ?? null,
    },
    expired,
    expiresAt,
    weakSecret,
    signatureValid,
    issues,
  };
}
