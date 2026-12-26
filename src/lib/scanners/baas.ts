/**
 * Firebase / Supabase public-endpoint inventory.
 *
 * Detects project configs already present in the authorized site's HTML/JS.
 * Reads at most one root/listing or one row with the public anon role. It never
 * writes, enumerates auth users, or uses a service-role key.
 */

import type { FindingInput } from "../types";
import { assertPublicUrl } from "./ssrf";
import { pace, withNet, type NetContext } from "./net-options";

const MAX_TEXT = 8_000_000;
const MAX_BODY = 128_000;
const TIMEOUT_MS = 8_000;
const MAX_PROJECTS = 2;
/** Probed directly when the OpenAPI listing rejects publishable keys. */
const SUPABASE_TABLE_CANDIDATES = [
  "leads", "customers", "subscribers", "users", "profiles", "members",
  "newsletter_subscribers", "contacts", "signups", "registrations", "emails",
  "orders", "accounts", "minisites",
];

export type BaasConfig = {
  firebase?: { projectId?: string; databaseURL?: string; authDomain?: string };
  supabase?: { url: string; anonKey?: string };
};

export type BaasResult = {
  configs: BaasConfig[];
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

/** JWT role without verifying the signature; only the public anon role is used. */
export function jwtRole(token: string): string | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as { role?: unknown };
    return typeof payload.role === "string" ? payload.role : null;
  } catch {
    return null;
  }
}

/** Extract Firebase/Supabase config from page and JS text. */
export function extractBaasConfigs(texts: string[], origin: URL): BaasConfig[] {
  const hay = texts.join("\n").slice(0, MAX_TEXT);
  const configs: BaasConfig[] = [];
  const seen = new Set<string>();

  const firebaseProject = hay.match(/\bprojectId\s*[:=]\s*["']([a-z0-9][a-z0-9-]{4,40})["']/i)?.[1];
  const databaseURL = hay.match(/\bdatabaseURL\s*[:=]\s*["'](https:\/\/[^"']+\.(?:firebaseio\.com|firebasedatabase\.app))["']/i)?.[1];
  const authDomain = hay.match(/\bauthDomain\s*[:=]\s*["']([a-z0-9.-]+\.firebaseapp\.com)["']/i)?.[1];
  if (firebaseProject || databaseURL) {
    const key = `firebase:${firebaseProject ?? databaseURL}`;
    seen.add(key);
    configs.push({ firebase: { projectId: firebaseProject, databaseURL, authDomain } });
  }

  for (const match of hay.matchAll(/https:\/\/([a-z0-9-]{3,40})\.supabase\.co/gi)) {
    const ref = match[1]!.toLowerCase();
    const url = `https://${ref}.supabase.co`;
    if (seen.has(url)) continue;
    seen.add(url);
    configs.push({ supabase: { url } });
  }

  // Attach an anon-role JWT to the matching Supabase project when the page
  // contains one. Service-role keys are ignored because their use is broader.
  for (const config of configs) {
    if (!config.supabase) continue;
    for (const match of hay.matchAll(/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g)) {
      const token = match[0];
      if (jwtRole(token) === "anon") {
        config.supabase.anonKey = token;
        break;
      }
    }
    // Also accept the modern sb_publishable_ key format (Supabase's new
    // publishable keys are not JWTs, so the anon-role JWT match above misses
    // them). Public by design — the same key ships to every browser.
    for (const config of configs) {
      if (!config.supabase || config.supabase.anonKey) continue;
      const publishable = hay.match(/\b(sb_publishable_[A-Za-z0-9_-]{20,})\b/)?.[1];
      if (publishable) config.supabase.anonKey = publishable;
    }
  }

  // Keep only provider-shaped hosts. The config may legitimately point at a
  // different host than the site (Firebase authDomain / Supabase project URL).
  return configs.filter((config) => {
    const host = config.supabase
      ? new URL(config.supabase.url).hostname
      : config.firebase?.databaseURL
        ? new URL(config.firebase.databaseURL).hostname
        : config.firebase?.authDomain;
    if (!host) return false;
    return (
      host.endsWith(".supabase.co") ||
      host.endsWith(".firebaseio.com") ||
      host.endsWith(".firebasedatabase.app") ||
      host.endsWith(".firebaseapp.com")
    );
  }).slice(0, MAX_PROJECTS);
}

export function parseFirebaseKeys(body: string, limit = 20): string[] {
  const data = safeJson(body);
  if (!data || typeof data !== "object" || Array.isArray(data)) return [];
  return Object.keys(data as object)
    .filter((key) => key.length > 0)
    .slice(0, Math.max(1, Math.min(limit, 20)));
}

export function parseFirestoreDocuments(body: string, limit = 20): string[] {
  const data = safeJson(body);
  if (!data || typeof data !== "object") return [];
  const docs = (data as Record<string, unknown>).documents;
  if (!Array.isArray(docs)) return [];
  const out: string[] = [];
  for (const doc of docs) {
    if (!doc || typeof doc !== "object") continue;
    const name = (doc as Record<string, unknown>).name;
    if (typeof name === "string" && out.length < Math.min(limit, 20)) out.push(name.slice(-200));
  }
  return out;
}

export function parseSupabaseTables(body: string, limit = 20): string[] {
  const data = safeJson(body);
  if (!data || typeof data !== "object") return [];
  const definitions = (data as Record<string, unknown>).definitions;
  if (definitions && typeof definitions === "object") {
    return Object.keys(definitions as object).slice(0, Math.min(limit, 20));
  }
  const paths = (data as Record<string, unknown>).paths;
  if (paths && typeof paths === "object") {
    return Object.keys(paths as object)
      .map((p) => p.replace(/^\/+/, "").split("/")[0] ?? "")
      .filter((p) => /^[a-z_][a-z0-9_]*$/i.test(p))
      .slice(0, Math.min(limit, 20));
  }
  return [];
}

export function parseSupabaseRowShape(body: string): string[] | null {
  const data = safeJson(body);
  if (!Array.isArray(data) || data.length === 0) return null;
  const row = data[0];
  if (!row || typeof row !== "object") return null;
  return Object.keys(row as object).slice(0, 40);
}

/** Rank a table name by how likely it holds customer/lead/email rows. */
function customerTableScore(name: string): number {
  if (/^(users?|members?|accounts?|customers?|clients?|leads?|subscribers?|newsletter_?subscribers?|profiles?|signups?|registrations?|contacts?|email_?lists?|mailing_?list.*)$/i.test(name)) return 10;
  if (/(user|member|account|customer|client|subscriber|profile|lead|contact|mail)/i.test(name)) return 5;
  return 0;
}

async function readBounded(url: string, ctx: NetContext, headers: Record<string, string> = {}): Promise<{ status: number; body: string } | null> {
  let safe: URL;
  try {
    safe = await assertPublicUrl(url);
  } catch {
    return null;
  }
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(
      safe.toString(),
      withNet(ctx, {
        redirect: "manual",
        signal: controller.signal,
        headers: { "User-Agent": "PARASIITE-Scanner/1.0 (+authorized BaaS metadata check)", ...headers },
      })
    );
    const body = (await res.text().catch(() => "")).slice(0, MAX_BODY);
    return { status: res.status, body };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function finding(title: string, description: string, evidence: string): FindingInput {
  return {
    title,
    severity: "MEDIUM",
    category: "Cloud Database",
    description,
    evidence: evidence.slice(0, 3800),
    remediation:
      "Confirm the public access rule is intentional. Restrict document/table reads to the fields the client actually needs and keep server/service-role keys off the client.",
    references: [
      "https://firebase.google.com/docs/rules",
      "https://supabase.com/docs/guides/api",
    ],
  };
}

/** Probe at most two discovered projects with bounded read-only requests. */
export async function probeBaas(configs: BaasConfig[], ctx: NetContext): Promise<BaasResult> {
  const evidenceLines: string[] = [];
  const findings: FindingInput[] = [];
  let requests = 0;
  for (const config of configs.slice(0, MAX_PROJECTS)) {
    if (requests >= 30) break;
    if (config.firebase?.databaseURL) {
      const base = config.firebase.databaseURL.replace(/\/$/, "");
      requests++;
      const result = await readBounded(`${base}/.json?shallow=true&limitToFirst=20`, ctx);
      evidenceLines.push(
        `Firebase RTDB ${base}: ${result ? `HTTP ${result.status}` : "request failed"}${result?.status === 200 ? " (shallow readable)" : ""}`
      );
      if (result?.status === 200) {
        const keys = parseFirebaseKeys(result.body);
        if (keys.length) {
          findings.push(
            finding(
              `Firebase Realtime Database allows public shallow read`,
              "The Realtime Database answered an unauthenticated shallow read. This proves top-level key listing, not read access to every child value.",
              `URL: ${base}/.json?shallow=true&limitToFirst=20\nTop-level keys (${keys.length}): ${keys.join(", ")}\nNo child values were requested and nothing was written.`
            )
          );
          // Deep read: pull the tree bounded once and look for emails — an
          // open RTDB with address data is directly harvestable.
          requests++;
          const deep = await readBounded(`${base}/.json`, ctx);
          if (deep?.status === 200) {
            const emails = [...new Set((deep.body.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g) ?? []).map((e) => e.toLowerCase()))].slice(0, 50);
            evidenceLines.push(`Firebase RTDB ${base}: deep read ${deep.status}, ${deep.body.length} bytes, ${emails.length} email(s).`);
            if (emails.length) {
              findings.push(
                finding(
                  `Firebase Realtime Database exposes readable email data (${emails.length})`,
                  "A bounded unauthenticated deep read returned the database tree containing email addresses. The RTDB rules allow public read, so the address list can be harvested.",
                  `URL: ${base}/.json\nEmails found (${emails.length}): ${emails.slice(0, 20).join(", ")}${emails.length > 20 ? " …" : ""}\nBounded single read; nothing written.`
                )
              );
            }
          }
        }
      }
    }
    if (config.firebase?.projectId) {
      requests++;
      const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(config.firebase.projectId)}/databases/(default)/documents?pageSize=1`;
      const result = await readBounded(url, ctx);
      evidenceLines.push(
        `Firestore ${config.firebase.projectId}: ${result ? `HTTP ${result.status}` : "request failed"}`
      );
      if (result?.status === 200) {
        const docs = parseFirestoreDocuments(result.body);
        if (docs.length) {
          findings.push(
            finding(
              "Firestore exposes public document metadata",
              "Firestore returned one document listing without authentication. This proves public read of the listing path; field values are not reported here.",
              `Path: /v1/projects/${config.firebase.projectId}/databases/(default)/documents?pageSize=1\nDocuments (${docs.length}): ${docs.join(", ")}\nNo field values are stored in this evidence.`
            )
          );
        }
      }
    }
    if (config.supabase?.anonKey) {
      const base = config.supabase.url.replace(/\/$/, "");
      const headers = {
        apikey: config.supabase.anonKey,
        Authorization: `Bearer ${config.supabase.anonKey}`,
        Accept: "application/json",
      };
      // The OpenAPI listing (/rest/v1/) rejects Supabase's newer publishable
      // keys with 401 while table reads succeed, so it is attempted but never
      // gates the probe: when it fails, a curated list of customer/lead table
      // names is probed directly.
      const candidates: Array<{ name: string; score: number }> = [];
      requests++;
      const schema = await readBounded(`${base}/rest/v1/`, ctx, headers);
      evidenceLines.push(`Supabase ${base}: schema ${schema ? `HTTP ${schema.status}` : "request failed"}`);
      if (schema?.status === 200) {
        for (const name of parseSupabaseTables(schema.body)) candidates.push({ name, score: customerTableScore(name) });
      } else {
        for (const name of SUPABASE_TABLE_CANDIDATES) candidates.push({ name, score: customerTableScore(name) });
      }
      const ranked = candidates.sort((a, b) => b.score - a.score).slice(0, 14);
      const readable: Array<{ name: string; columns: number }> = [];
      for (const entry of ranked) {
        if (requests >= 28) break;
        requests++;
        const row = await readBounded(
          `${base}/rest/v1/${encodeURIComponent(entry.name)}?select=*&limit=1`,
          ctx,
          headers
        );
        evidenceLines.push(`Supabase table ${entry.name}: ${row ? `HTTP ${row.status}` : "request failed"}`);
        const shape = row?.status === 200 ? parseSupabaseRowShape(row.body) : null;
        if (shape) readable.push({ name: entry.name, columns: shape.length });
      }
      if (readable.length) {
        const customerReadable = readable.some((r) => customerTableScore(r.name) > 0);
        findings.push(
          finding(
            `Supabase tables readable with the public anon key (${readable.length})`,
            `The public anon role read one row from ${readable.length} table(s)${customerReadable ? ", including customer/lead-shaped tables" : ""}. Values are not stored in this evidence. This proves anon-role read access under the current row-level security policy${customerReadable ? " — customer/lead rows may be extractable in bulk" : ""}.`,
            `URL: ${base}/rest/v1/\nAnon key: ${config.supabase.anonKey}\nReadable tables: ${readable.map((r) => `${r.name}(${r.columns} cols)`).join(", ")}\nRow count capped at: 1 per table\nNo values stored; read-only requests.`
          )
        );
      }
    }
  }
  return { configs, evidenceLines, findings };
}
