/**
 * Data-exposure scanner for authorized targets.
 *
 * Looks for the surface that lets an outsider read a site's data without
 * credentials:
 *  1. Backend secrets shipped to the browser (Supabase / Firebase configs,
 *     anon keys, generic API keys, JWTs) found in HTML + linked JS.
 *  2. Open Backend-as-a-Service endpoints — when a Supabase project + anon key
 *     is found, probe common customer/lead tables to see whether row-level
 *     security actually blocks anonymous reads (the "can we dump the DB" test).
 *  3. Exposed config / backup / VCS files (.env, wp-config.php, .git, SQL dumps).
 *  4. A bounded, non-destructive SQL-injection probe on injectable query params.
 *
 * Read-only and bounded: it never writes, never uses a service-role key, never
 * enumerates auth users, and caps every request count. SSRF-guarded.
 */

import { assertPublicUrl } from "./ssrf";
import { createNetContext, pace, withNet, closeNetContext, type NetContext, type NetOptions } from "./net-options";
import type { Severity } from "../types";

const TIMEOUT_MS = 15_000;
const MAX_BODY_CHARS = 600_000;
const MAX_JS_BUNDLES = 20;
const MAX_JS_BYTES = 400_000;
const MAX_URLS = 30;
const MAX_TABLE_PROBES = 45;
const MAX_CONFIG_PROBES = 24;
const MAX_Sqli_PROBES = 12;

// ---------------------------------------------------------------------------
// Secret extraction
// ---------------------------------------------------------------------------

export type BackendSecret =
  | { kind: "supabase"; url: string; anonKey?: string; ref: string }
  | { kind: "firebase"; projectId?: string; apiKey?: string; databaseURL?: string; authDomain?: string }
  | { kind: "api_key"; provider: string; value: string }
  | { kind: "jwt"; role: string | null; value: string };

const SUPABASE_URL_RE = /https:\/\/([a-z0-9-]{3,40})\.supabase\.co/gi;
const SUPABASE_PUBLISHABLE_RE = /\b(sb_publishable_[A-Za-z0-9_-]{20,})\b/g;
const JWT_RE = /\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})\b/g;

const GENERIC_API_KEYS: Array<{ provider: string; re: RegExp }> = [
  { provider: "Stripe", re: /\b((?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,})\b/g },
  { provider: "Google API", re: /\b(AIza[0-9A-Za-z_-]{30,40})\b/g },
  { provider: "AWS Access Key", re: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g },
  { provider: "GitHub token", re: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { provider: "Slack token", re: /\b(xox[bpars]-[A-Za-z0-9-]{10,})\b/g },
  { provider: "SendGrid", re: /\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b/g },
  { provider: "Twilio", re: /\b(SK[0-9a-fA-F]{32})\b/g },
  { provider: "OpenAI", re: /\b(sk-[A-Za-z0-9]{20,}|sk-pro-[A-Za-z0-9]{20,})\b/g },
  { provider: "Telegram bot token", re: /\b(\d{8,10}:[A-Za-z0-9_-]{30,})\b/g },
  { provider: "Mailgun", re: /\b(key-[A-Za-z0-9]{32})\b/g },
];

/** JWT role claim without verifying the signature (public anon role only). */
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

/** Redact a secret for display: keep enough to identify, hide the bulk. */
export function redactSecret(value: string): string {
  if (value.length <= 12) return value;
  return `${value.slice(0, 6)}…${value.slice(-4)} (${value.length} chars)`;
}

/** Extract every backend secret type from a block of text. */
export function extractSecrets(text: string): BackendSecret[] {
  // The caller already caps each input part (page HTML and every JS bundle
  // individually). Scan the whole concatenation — a 600KB cap here would let the
  // entry bundle alone consume the budget and truncate configs that live in
  // later, smaller chunks.
  const hay = text.slice(0, 8_000_000);
  const out: BackendSecret[] = [];
  const seen = new Set<string>();

  // Supabase projects
  for (const m of hay.matchAll(SUPABASE_URL_RE)) {
    const ref = m[1]!.toLowerCase();
    const url = `https://${ref}.supabase.co`;
    if (seen.has(url)) continue;
    seen.add(url);
    out.push({ kind: "supabase", url, ref });
  }
  // Attach a Supabase anon/publishable key to a discovered project.
  const publishable = [...hay.matchAll(SUPABASE_PUBLISHABLE_RE)].map((m) => m[1]!);
  const jwts = [...hay.matchAll(JWT_RE)].map((m) => m[1]!);
  const anonJwt = jwts.find((t) => jwtRole(t) === "anon");
  for (const s of out) {
    if (s.kind !== "supabase") continue;
    if (anonJwt) s.anonKey = anonJwt;
    else if (publishable[0]) s.anonKey = publishable[0];
  }
  for (const t of jwts) {
    const role = jwtRole(t);
    const key = `jwt:${t.slice(0, 16)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ kind: "jwt", role, value: t });
  }

  // Firebase config
  const projectId = hay.match(/\bprojectId\s*[:=]\s*["']([a-z0-9][a-z0-9-]{4,40})["']/i)?.[1];
  const databaseURL = hay.match(/\bdatabaseURL\s*[:=]\s*["'](https:\/\/[^"']+\.(?:firebaseio\.com|firebasedatabase\.app))["']/i)?.[1];
  const authDomain = hay.match(/\bauthDomain\s*[:=]\s*["']([a-z0-9.-]+\.firebaseapp\.com)["']/i)?.[1];
  const firebaseApiKey = hay.match(/\bAIza[0-9A-Za-z_-]{30,40}\b/)?.[0];
  if (projectId || databaseURL || firebaseApiKey) {
    out.push({ kind: "firebase", projectId, apiKey: firebaseApiKey, databaseURL, authDomain });
  }

  // Generic API keys
  for (const { provider, re } of GENERIC_API_KEYS) {
    for (const m of hay.matchAll(re)) {
      const value = m[1]!;
      const key = `key:${provider}:${value.slice(0, 10)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      // Skip keys already represented as a Supabase publishable key.
      if (provider === "OpenAI" && value.startsWith("sb_")) continue;
      out.push({ kind: "api_key", provider, value });
    }
  }

  return out;
}

// ---------------------------------------------------------------------------
// Supabase open-endpoint probe
// ---------------------------------------------------------------------------

export type BaasTableProbe = {
  table: string;
  status: number;
  rows: number;
  verdict: "READABLE" | "EMPTY_OR_RLS" | "AUTH_REQUIRED" | "NO_TABLE" | "ERROR";
  sample?: string;
};

/** Table names most likely to hold customer / lead / order data. */
const CUSTOMER_TABLES = [
  "leads", "customers", "buyers", "buyer_clients", "users", "profiles", "user_profiles",
  "orders", "purchases", "subscriptions", "contacts", "emails", "email_leads",
  "signups", "registrations", "members", "subscribers", "newsletter_subscribers",
  "client_sites", "businesses", "engagements", "offerings", "partner_conversions",
  "partner_payouts", "team_members", "minisites", "articles", "jv_partners",
  "affiliates", "referrals", "transactions", "payments", "invoices", "carts",
  "checkouts", "webhooks", "admin_users", "roles", "user_roles",
  "minisite_purchases", "partner_postbacks", "partner_postback_logs",
];

async function probeSupabaseTable(url: URL, anonKey: string, table: string, ctx: NetContext): Promise<BaasTableProbe> {
  const endpoint = `${url.toString().replace(/\/$/, "")}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`;
  try {
    const res = await fetch(
      endpoint,
      withNet(ctx, {
        headers: { apikey: anonKey, Authorization: `Bearer ${anonKey}`, Accept: "application/json", "Prefer": "count=exact" },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      })
    );
    const cr = res.headers.get("content-range") ?? "";
    const total = Number(cr.split("/") [1] ?? NaN);
    let rows = Number.isFinite(total) ? total : 0;
    let sample: string | undefined;
    if (res.ok) {
      const body = await res.text();
      rows = rows || (body.trim().startsWith("[") && body.trim() !== "[]" ? 1 : 0);
      sample = body.slice(0, 200);
    }
    let verdict: BaasTableProbe["verdict"];
    if (res.status === 401 || res.status === 403) verdict = "AUTH_REQUIRED";
    else if (res.status === 404) verdict = "NO_TABLE";
    else if (!res.ok) verdict = "ERROR";
    else if (rows > 0) verdict = "READABLE";
    else verdict = "EMPTY_OR_RLS";
    return { table, status: res.status, rows, verdict, sample };
  } catch (e) {
    return { table, status: 0, rows: 0, verdict: "ERROR", sample: e instanceof Error ? e.message : undefined };
  }
}

async function probeSupabaseProject(secret: BackendSecret & { kind: "supabase" }, ctx: NetContext): Promise<BaasTableProbe[]> {
  if (!secret.anonKey) return [];
  const probes: BaasTableProbe[] = [];
  for (const table of CUSTOMER_TABLES.slice(0, MAX_TABLE_PROBES)) {
    await pace(ctx);
    probes.push(await probeSupabaseTable(new URL(secret.url), secret.anonKey, table, ctx));
  }
  return probes;
}

// ---------------------------------------------------------------------------
// Config / backup / VCS file probe
// ---------------------------------------------------------------------------

export type ConfigFileHit = { path: string; status: number; kind: string; snippet: string };

const CONFIG_FILES: Array<{ path: string; kind: string; signature: RegExp }> = [
  { path: "/.env", kind: "env", signature: /^[A-Z0-9_]+\s*=\s*/m },
  { path: "/.env.local", kind: "env", signature: /^[A-Z0-9_]+\s*=\s*/m },
  { path: "/.env.production", kind: "env", signature: /^[A-Z0-9_]+\s*=\s*/m },
  { path: "/wp-config.php", kind: "wp-config", signature: /DB_NAME|DB_PASSWORD|wp-config/i },
  { path: "/wp-config.php.bak", kind: "wp-config", signature: /DB_NAME|DB_PASSWORD/i },
  { path: "/.git/config", kind: "git-config", signature: /\[core\]|repositoryformatversion/i },
  { path: "/.git/HEAD", kind: "git-head", signature: /^ref:\s+refs\//m },
  { path: "/config.js", kind: "config-js", signature: /api[_-]?key|secret|token|supabase|firebase/i },
  { path: "/backup.sql", kind: "sql-dump", signature: /INSERT INTO|CREATE TABLE|DROP TABLE/i },
  { path: "/db.sql", kind: "sql-dump", signature: /INSERT INTO|CREATE TABLE/i },
  { path: "/database.sql", kind: "sql-dump", signature: /INSERT INTO|CREATE TABLE/i },
  { path: "/dump.sql", kind: "sql-dump", signature: /INSERT INTO|CREATE TABLE/i },
  { path: "/package.json", kind: "package-json", signature: /"name"\s*:\s*"/ },
  { path: "/composer.json", kind: "composer-json", signature: /"name"\s*:\s*"/ },
  { path: "/phpinfo.php", kind: "phpinfo", signature: /phpinfo\(\)|PHP Version/i },
  { path: "/server-status", kind: "apache-status", signature: /Server since|Apache Server/i },
  { path: "/.aws/credentials", kind: "aws-creds", signature: /\[default\]|aws_access_key_id/i },
  { path: "/robots.txt", kind: "robots", signature: /User-agent:/i },
  { path: "/sitemap.xml", kind: "sitemap", signature: /<urlset|<sitemap/i },
  { path: "/.well-known/security.txt", kind: "security-txt", signature: /Contact:|Expires:/i },
];

async function probeConfigFiles(url: URL, ctx: NetContext): Promise<ConfigFileHit[]> {
  const hits: ConfigFileHit[] = [];
  const origin = `${url.protocol}//${url.host}`;
  for (const file of CONFIG_FILES.slice(0, MAX_CONFIG_PROBES)) {
    await pace(ctx);
    try {
      const res = await fetch(
        `${origin}${file.path}`,
        withNet(ctx, { headers: { "User-Agent": "PARASIITE-DataExposure/1.0" }, redirect: "follow", signal: AbortSignal.timeout(TIMEOUT_MS) })
      );
      if (res.status === 404 || res.status === 403 || res.status === 401 || res.status === 301 || res.status === 302) continue;
      if (!res.ok) continue;
      // The content signature is the real filter: SPA catch-alls return HTML that
      // won't match, while phpinfo/robots/sitemap etc. match their own signature.
      const body = (await res.text()).slice(0, 2000);
      if (!file.signature.test(body)) continue;
      hits.push({ path: file.path, status: res.status, kind: file.kind, snippet: body.slice(0, 300) });
    } catch {
      // ignore individual probe failures
    }
  }
  return hits;
}

// ---------------------------------------------------------------------------
// Bounded SQLi probe
// ---------------------------------------------------------------------------

export type SqliCandidate = { param: string; payload: string; signal: string; statusDelta: number };

const SQLI_PAYLOADS = ["'", "'--", "' OR 1=1--", "1 UNION SELECT NULL--"];
const SQL_ERROR_RE =
  /(you have an error in your sql syntax|warning: mysql|mysqli_|unclosed quotation|pg_query\(\)|postgresql.*error|unterminated quoted string|sqlite_error|no such column|ora-\d{5}|sqlstate\[|syntax error (near|at)|invalid column name|division by zero)/i;

const INJECTABLE_PARAM_RE = /^(id|pid|cat|cid|item|page|prod|product|user|uid|thread|article|news|post|view|sort|order|q|query|search|keyword|file|dir|path|sid|gid|key|num|ref)$/i;

async function probeSqlInjection(url: URL, ctx: NetContext): Promise<SqliCandidate[]> {
  const params = [...url.searchParams.entries()].filter(([k]) => INJECTABLE_PARAM_RE.test(k)).slice(0, 3);
  if (params.length === 0) return [];

  const base = new URL(url.toString());
  for (const [k] of params) base.searchParams.delete(k);
  let baselineStatus = 0;
  let baselineLen = 0;
  try {
    await pace(ctx);
    const res = await fetch(base.toString(), withNet(ctx, { headers: { "User-Agent": "PARASIITE-DataExposure/1.0" }, signal: AbortSignal.timeout(TIMEOUT_MS) }));
    baselineStatus = res.status;
    baselineLen = (await res.text()).length;
  } catch {
    return [];
  }

  const candidates: SqliCandidate[] = [];
  for (const [k, v] of params) {
    for (const payload of SQLI_PAYLOADS.slice(0, 3)) {
      if (candidates.length >= MAX_Sqli_PROBES) break;
      await pace(ctx);
      const test = new URL(base.toString());
      test.searchParams.set(k, `${v}${payload}`);
      try {
        const res = await fetch(test.toString(), withNet(ctx, { headers: { "User-Agent": "PARASIITE-DataExposure/1.0" }, signal: AbortSignal.timeout(TIMEOUT_MS) }));
        const body = await res.text();
        const errMatch = body.match(SQL_ERROR_RE);
        if (errMatch) {
          candidates.push({ param: k, payload, signal: errMatch[0]!.slice(0, 120), statusDelta: res.status - baselineStatus });
        } else if (Math.abs(body.length - baselineLen) > 500 && res.status === baselineStatus) {
          candidates.push({ param: k, payload, signal: `response size shifted ${baselineLen}→${body.length}`, statusDelta: 0 });
        }
      } catch {
        // ignore
      }
    }
  }
  return candidates;
}

// ---------------------------------------------------------------------------
// Per-target orchestration
// ---------------------------------------------------------------------------

export type DataExposureResult = {
  url: string;
  status: number;
  secrets: BackendSecret[];
  baasProbes: BaasTableProbe[];
  configHits: ConfigFileHit[];
  sqli: SqliCandidate[];
  error?: string;
};

export type DataExposureOutput = {
  results: DataExposureResult[];
  readableTables: Array<{ url: string; table: string; rows: number }>;
  scannedAt: string;
  note: string;
};

function severityForSecret(s: BackendSecret): Severity {
  if (s.kind === "supabase" && s.anonKey) return "MEDIUM";
  if (s.kind === "firebase" && (s.apiKey || s.databaseURL)) return "MEDIUM";
  if (s.kind === "api_key") return "MEDIUM";
  if (s.kind === "jwt") return s.role === "anon" ? "LOW" : "MEDIUM";
  return "INFO";
}

async function scanTarget(raw: string, opts?: NetOptions): Promise<DataExposureResult> {
  const ctx = createNetContext(opts);
  try {
    const url = await assertPublicUrl(raw);
    const res = await fetch(
      url.toString(),
      withNet(ctx, { headers: { "User-Agent": "PARASIITE-DataExposure/1.0", Accept: "text/html,application/xhtml+xml" }, redirect: "follow", signal: AbortSignal.timeout(TIMEOUT_MS) })
    );
    const html = (await res.text()).slice(0, MAX_BODY_CHARS);

    // Gather same-origin JS bundles: <script src> plus modulepreload/preload
    // <link> tags (Vite/TanStack SPAs ship most code in preloaded chunks, and
    // backend configs commonly live there rather than in the entry bundle).
    const jsUrls = new Set<string>();
    const addJs = (src: string) => {
      if (!/^https?:\/\//i.test(src) || src.startsWith(url.origin)) jsUrls.add(src);
    };
    for (const m of html.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+\.js(?:\?[^"']*)?)["']/gi)) addJs(m[1]!);
    for (const m of html.matchAll(/<link\b[^>]*>/gi)) {
      const tag = m[0];
      if (!/\brel\s*=\s*["'](?:module)?preload["']/i.test(tag)) continue;
      const href = tag.match(/\bhref\s*=\s*["']([^"']+\.js(?:\?[^"']*)?)["']/i)?.[1];
      if (href) addJs(href);
    }
    const scriptSrcs = [...jsUrls].slice(0, MAX_JS_BUNDLES);

    let jsText = "";
    for (const src of scriptSrcs) {
      await pace(ctx);
      try {
        const jsUrl = new URL(src, url.origin);
        const r = await fetch(jsUrl.toString(), withNet(ctx, { headers: { "User-Agent": "PARASIITE-DataExposure/1.0" }, signal: AbortSignal.timeout(TIMEOUT_MS) }));
        if (r.ok) jsText += `\n${(await r.text()).slice(0, MAX_JS_BYTES)}`;
      } catch {
        // ignore bundle failures
      }
    }

    const secrets = extractSecrets(`${html}\n${jsText}`);

    // Probe any Supabase project that shipped an anon/publishable key.
    const baasProbes: BaasTableProbe[] = [];
    const supabase = secrets.find((s): s is BackendSecret & { kind: "supabase" } => s.kind === "supabase" && Boolean(s.anonKey));
    if (supabase) {
      const probes = await probeSupabaseProject(supabase, ctx);
      baasProbes.push(...probes);
    }

    const configHits = await probeConfigFiles(url, ctx);
    const sqli = await probeSqlInjection(url, ctx);

    return { url: raw, status: res.status, secrets, baasProbes, configHits, sqli };
  } catch (e) {
    return { url: raw, status: 0, secrets: [], baasProbes: [], configHits: [], sqli: [], error: e instanceof Error ? e.message : "Scan failed." };
  } finally {
    await closeNetContext(ctx);
  }
}

/** Scan one or more targets for data-exposure surface. */
export async function scanDataExposure(rawUrls: string[], opts?: NetOptions): Promise<DataExposureOutput> {
  const urls = rawUrls.map((u) => u.trim()).filter(Boolean).slice(0, MAX_URLS);
  if (urls.length === 0) throw new Error("Provide at least one URL.");

  const results: DataExposureResult[] = [];
  for (const u of urls) {
    await pace(createNetContext(opts));
    results.push(await scanTarget(u, opts));
  }

  const readableTables: Array<{ url: string; table: string; rows: number }> = [];
  for (const r of results) {
    for (const p of r.baasProbes) {
      if (p.verdict === "READABLE") readableTables.push({ url: r.url, table: p.table, rows: p.rows });
    }
  }

  return {
    results,
    readableTables,
    scannedAt: new Date().toISOString(),
    note:
      "Read-only data-exposure surface. Supabase probes use the public anon role only (never a service-role key) and read at most one row per table. Config-file and SQLi probes are bounded and non-destructive. Confirm you are authorized to test each target.",
  };
}

export { severityForSecret };
