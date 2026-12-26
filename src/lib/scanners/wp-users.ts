/**
 * WordPress REST user enumeration.
 *
 * `/wp-json/wp/v2/users` on a default WordPress install lists author slugs
 * (which usually equal usernames) without authentication, and on many
 * misconfigured sites also leaks `email` fields. Both feed the credential
 * pipeline: slugs become password-spray usernames, emails become leads.
 *
 * Bounded: two GET requests (pretty permalinks + rest_route fallback), capped
 * response, read-only. Also works on the login-discovery level even when the
 * REST API is disabled, by reporting the surface itself.
 */

import type { FindingInput } from "../types";
import { assertPublicUrl } from "./ssrf";
import { pace, type NetContext } from "./net-options";

const TIMEOUT_MS = 10_000;
const MAX_BODY = 400_000;
const MAX_USERS = 20;

type WpUser = {
  id?: number | null;
  name?: string;
  slug?: string;
  email?: string | null;
  url?: string;
  description?: string;
};

export type WpUsersResult = {
  detected: boolean;
  restEnabled: boolean;
  users: Array<{ id: number | null; name: string; slug: string; email: string | null }>;
  emails: string[];
  evidenceLines: string[];
  findings: FindingInput[];
};

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function collectUsers(body: string): WpUser[] {
  const data = safeJson(body);
  if (!Array.isArray(data)) return [];
  const out: WpUser[] = [];
  for (const entry of data as unknown[]) {
    if (!entry || typeof entry !== "object") continue;
    const u = entry as Record<string, unknown>;
    if (typeof u.slug !== "string" && typeof u.name !== "string") continue;
    if (out.length >= MAX_USERS) break;
    out.push({
      id: typeof u.id === "number" ? u.id : null,
      name: typeof u.name === "string" ? u.name.slice(0, 80) : "",
      slug: typeof u.slug === "string" ? u.slug.slice(0, 80) : "",
      email: typeof u.email === "string" && /@/.test(u.email) ? u.email.slice(0, 120) : null,
    });
  }
  return out;
}

async function fetchJson(url: string, ctx: NetContext): Promise<string | null> {
  const safe = await assertPublicUrl(url).catch(() => null);
  if (!safe) return null;
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(safe.toString(), {
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": "PARASIITE-Scanner/1.0 (+authorized security scan)",
        Accept: "application/json",
      },
    });
    if (res.status !== 200) return null;
    const ct = res.headers.get("content-type") ?? "";
    if (!/json/i.test(ct) && !res.url.includes("rest_route")) return null;
    return (await res.text().catch(() => "")).slice(0, MAX_BODY);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** Probe the target's WordPress REST user endpoint. Never throws. */
export async function probeWpUsers(origin: URL, ctx: NetContext): Promise<WpUsersResult> {
  const result: WpUsersResult = {
    detected: false,
    restEnabled: false,
    users: [],
    emails: [],
    evidenceLines: [],
    findings: [],
  };

  const candidates = [
    `${origin.origin.replace(/\/$/, "")}/wp-json/wp/v2/users`,
    `${origin.origin.replace(/\/$/, "")}/?rest_route=/wp/v2/users`,
  ];

  let body: string | null = null;
  let usedUrl: string | null = null;
  for (const candidate of candidates) {
    body = await fetchJson(candidate, ctx);
    if (body) {
      usedUrl = candidate;
      break;
    }
  }
  if (!body || !usedUrl) {
    result.evidenceLines.push("WordPress REST user endpoint not found or not JSON (probe: /wp-json/wp/v2/users).");
    return result;
  }

  const users = collectUsers(body);
  result.detected = true;
  result.restEnabled = true;
  result.users = users.map((u) => ({ id: u.id ?? null, name: u.name ?? "", slug: u.slug ?? "", email: u.email ?? null }));
  for (const u of users) {
    if (u.email) result.emails.push(u.email);
  }

  const slugs = users.map((u) => u.slug).filter(Boolean);
  const emails = [...new Set(result.emails)];
  result.evidenceLines.push(
    `WordPress REST users endpoint: ${usedUrl}\nUsers listed (${users.length}): ${slugs.join(", ") || "(none)"}\nEmails exposed: ${emails.length ? emails.join(", ") : "none (default hide)"}\nRead-only request.`
  );

  if (users.length) {
    result.findings.push({
      title: `WordPress REST API exposes ${users.length} user account(s)`,
      severity: emails.length ? "HIGH" : "MEDIUM",
      category: "Information Disclosure",
      description:
        "The WordPress REST user endpoint lists registered accounts without authentication. Slugs usually equal login usernames, giving attackers a verified username list for credential attacks" +
        (emails.length ? "; this instance additionally leaks account email addresses." : "."),
      evidence: result.evidenceLines.join("\n").slice(0, 3800),
      remediation: "Restrict user listing via a security plugin or server rule (e.g. filter rest_endpoints), and never expose email fields in the REST response.",
      references: ["https://developer.wordpress.org/rest-api/reference/users/"],
    });
  }
  return result;
}
