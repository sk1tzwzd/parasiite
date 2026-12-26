/**
 * Read-only validation of Google Cloud service-account keys found in dumps.
 * Signs a short-lived RS256 JWT with the private key and asks Google's OAuth
 * token endpoint for a read-only token — a 200 with access_token proves the key
 * is live (nothing is written to the GCP project).
 */

import { createSign } from "node:crypto";

export type GcsValidation = { status: "ACTIVE" | "INACTIVE" | "UNKNOWN"; detail: string };

export async function validateGcsServiceAccount(sa: {
  client_email?: unknown;
  private_key?: unknown;
}): Promise<GcsValidation> {
  const email = typeof sa.client_email === "string" ? sa.client_email.trim() : "";
  const key = typeof sa.private_key === "string" ? sa.private_key : "";
  if (!email || !key.includes("BEGIN PRIVATE KEY")) {
    return { status: "UNKNOWN", detail: "missing client_email or private_key" };
  }
  try {
    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" }), "utf8").toString("base64url");
    const claims = Buffer.from(
      JSON.stringify({
        iss: email,
        scope: "https://www.googleapis.com/auth/devstorage.read_only",
        aud: "https://oauth2.googleapis.com/token",
        iat: now,
        exp: now + 3600,
      }),
      "utf8"
    ).toString("base64url");
    const unsigned = `${header}.${claims}`;
    const signer = createSign("RSA-SHA256");
    signer.update(unsigned);
    signer.end();
    const signature = signer.sign(key).toString("base64url");
    const assertion = `${unsigned}.${signature}`;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12_000);
    try {
      const res = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: `grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=${encodeURIComponent(assertion)}`,
        signal: controller.signal,
      });
      const text = (await res.text().catch(() => "")).slice(0, 800);
      if (res.ok && /"access_token"/.test(text)) {
        return { status: "ACTIVE", detail: `Google OAuth token issued for ${email} (devstorage.read_only)` };
      }
      return { status: "INACTIVE", detail: `OAuth token endpoint HTTP ${res.status}: ${text.slice(0, 240)}` };
    } finally {
      clearTimeout(timer);
    }
  } catch (e) {
    return { status: "UNKNOWN", detail: `validation error: ${(e as Error).message.slice(0, 160)}` };
  }
}
