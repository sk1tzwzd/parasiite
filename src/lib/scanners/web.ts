import tls from "node:tls";
import { analyze } from "../claude";
import type { AnalysisResult } from "../types";
import { computeRiskScore, type Severity } from "../types";
import {
  BYPASS_EXTENSION_SAMPLES,
  findAcceptBypassGaps,
} from "../upload-policy";
import {
  contactFinding,
  discoverWebsiteContacts,
  formatContactEvidence,
  hasUsefulContacts,
} from "./contact";
import { probeDefaultAuth } from "./auth-probe";
import { runExternalTools } from "./external-tools";
import { checkHeartbleed, heartbleedEvidenceLine, heartbleedFinding } from "./heartbleed";
import { checkShellshock, shellshockEvidenceLine, shellshockFinding } from "./shellshock";
import { probeLlmSurface, type LlmProbeResult } from "./llm-probe";
import { probeHttpRateLimit, rateLimitEvidenceLine } from "./rate-limit-probe";
import {
  createNetContext,
  closeNetContext,
  pace,
  withNet,
  pickProxy,
  type NetContext,
  type NetOptions,
} from "./net-options";
import type { FindingInput } from "../types";
import { assertPublicUrl } from "./ssrf";
import { mapLimit } from "../concurrency";
import { detectChallengeWall, challengeWallEvidence, challengeWallFinding } from "./challenge-wall";
import { probeApiInventory } from "./api-inventory";
import { extractBaasConfigs, probeBaas } from "./baas";
import { probeWpUsers } from "./wp-users";
import { probeWpVulns } from "./wp-vuln";
import { enumerateSmtpUsers } from "./smtp-enum";
import { probeNemesiis } from "./nemesiis";
import { probeVslSwipe } from "./vsl-swipe";
import { probeHarvest } from "./harvest";
import { looksLikeNextAppRouter, probeReact2Shell } from "./react2shell";
import { looksLikeNext, probeNextSurface } from "./nextjs";
import { probeWpMcp } from "./wp-mcp";
import { probeGrav } from "./grav";
import { probeRoller } from "./roller";
import { probeAdminPanels } from "./admin-panels";
import {
  noSqlLikely,
  noSqlPair,
  protoCanary,
  protoReflected,
  sstiCanary,
  sstiEvaluated,
  xxeCanary,
  xxeEvaluated,
} from "./canary";

// Security-relevant response headers we explicitly look for.
const SECURITY_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy",
  "cross-origin-resource-policy",
  "x-xss-protection",
];

// Headers that leak infrastructure detail and should ideally be removed.
const DISCLOSURE_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-generator"];

// Database error signatures used for error-based SQL injection detection.
const SQL_ERROR_SIGNATURES = [
  /you have an error in your sql syntax/i,
  /warning: mysql/i,
  /mysql_fetch_|mysqli_|mysql_/i,
  /unclosed quotation mark after the character string/i,
  /quoted string not properly terminated/i,
  /pg_query\(\)|postgresql.*error|unterminated quoted string|psql:/i,
  /sqlite_error|sqlite3::|no such column|unrecognized token/i,
  /ora-\d{5}/i,
  /odbc.*driver|microsoft ole db provider|oledb/i,
  /supplied argument is not a valid mysql/i,
  /system\.data\.sqlclient\.sqlexception|sqlserver/i,
  /syntax error.*near|unexpected end of sql/i,
  /jdbc.*sql|java\.sql\.sql/i,
  /sqlstate\[|sql exception|sqlerror/i,
  /incorrect syntax near|invalid column name/i,
  /division by zero|xpath syntax error/i,
];

// Non-destructive SQLi payloads (error-based + boolean). No destructive DROP/UPDATE.
const SQLI_PAYLOADS = [
  { name: "quote", value: "'" },
  { name: "quote-comment", value: "'--" },
  { name: "double-quote", value: '"' },
  { name: "or-true", value: "' OR '1'='1" },
  { name: "or-true-comment", value: "' OR 1=1--" },
  { name: "paren-quote", value: "')" },
  { name: "union-null", value: "' UNION SELECT NULL--" },
];

const MAX_PROBE_REQUESTS = 48;
const MAX_BODY_CHARS = 80_000;
/** Pages fetched concurrently during the crawl (set to 1 when politely paced). */
const CRAWL_CONCURRENCY = 6;
/** Pages probed concurrently during active injection testing (1 when paced). */
const PROBE_CONCURRENCY = 4;

// Query params worth injecting into (classic injectable identifiers). Used to
// prioritize genuinely injectable endpoints (e.g. showforum.asp?id=) over auth /
// redirect noise when the probe budget is tight, and to point SQLMap at the
// parameter that actually matters instead of the first key it happens to see.
const INJECTABLE_PARAM =
  /^(id|pid|cat|catid|cid|item|itemid|page|pageid|prod|product|productid|user|userid|uid|thread|threadid|forum|forumid|article|articleid|news|newsid|post|postid|view|sort|order|orderby|group|groupid|q|query|search|keyword|s|file|dir|path|folder|sid|gid|key|no|num|ref|year|month|day)$/i;
// Redirect / CSRF / framework params that are never worth SQL-injecting and that
// pollute target selection (each distinct value spawns a near-duplicate URL,
// e.g. Login.asp?RetURL=A vs …=B). Deprioritized in scoring and skipped by SQLMap.
const NOISE_PARAM =
  /^(returl|returl|returnurl|returnto|return|redirect|redir|redirecturl|next|url|goto|dest|destination|continue|callback|csrf|csrftoken|token|authenticity_token|__viewstate|__eventvalidation|__eventtarget|__requestverificationtoken|utm_[a-z]+)$/i;

/** Param names present in a URL's query string (lower-cased, best-effort). */
function pageParamNames(url: string): string[] {
  try {
    return Array.from(new URL(url).searchParams.keys());
  } catch {
    return [];
  }
}

// Realistic browser headers so mature sites don't serve a blocked / bot / JS-only
// shell to the scanner (deep scans are authorization-gated). A dedicated UA
// still identifies us for anyone inspecting logs.
const BROWSER_HEADERS: Record<string, string> = {
  "User-Agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 PARASIITE-Scanner/1.0 (+authorized security scan)",
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
  "Upgrade-Insecure-Requests": "1",
};

// Common paths worth probing when a site's landing page exposes few in-site
// links (SPA shells, aggressive bot walls). Kept small + non-destructive.
const COMMON_SEED_PATHS = [
  "/login",
  "/signin",
  "/account/login",
  "/admin",
  "/search?q=test",
  "/api",
  "/api/v1",
  "/graphql",
  "/robots.txt",
  "/sitemap.xml",
  "/.well-known/security.txt",
  "/contact",
  "/products?id=1",
  "/index.php?id=1",
];

type ScanDepth = {
  crawlMaxPages: number;
  crawlMaxDepth: number;
  maxProbePages: number;
  probeBudgetSeed: number;
  probeBudgetPage: number;
  maxParams: number;
};

const DEPTH_STANDARD: ScanDepth = {
  crawlMaxPages: 30,
  crawlMaxDepth: 3,
  maxProbePages: 8,
  probeBudgetSeed: 20,
  probeBudgetPage: 10,
  maxParams: 4,
};

/** Authorized deep scans — deeper crawl + more probes. */
const DEPTH_DEEP: ScanDepth = {
  crawlMaxPages: 60,
  crawlMaxDepth: 4,
  maxProbePages: 20,
  probeBudgetSeed: 36,
  probeBudgetPage: 18,
  maxParams: 8,
};

interface TlsInfo {
  valid: boolean;
  protocol?: string;
  issuer?: string;
  validTo?: string;
  daysUntilExpiry?: number;
  error?: string;
}

function inspectTls(hostname: string, port: number): Promise<TlsInfo> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port, servername: hostname, timeout: 8000, rejectUnauthorized: false },
      () => {
        const cert = socket.getPeerCertificate();
        const authorized = socket.authorized;
        const issuerField = (cert?.issuer?.O || cert?.issuer?.CN) as string | string[] | undefined;
        const issuer = Array.isArray(issuerField) ? issuerField.join(", ") : issuerField;
        const validTo = cert?.valid_to;
        const daysUntilExpiry = validTo
          ? Math.round((new Date(validTo).getTime() - Date.now()) / 86_400_000)
          : undefined;
        resolve({
          valid: authorized,
          protocol: socket.getProtocol() ?? undefined,
          issuer,
          validTo,
          daysUntilExpiry,
          error: authorized ? undefined : socket.authorizationError?.toString(),
        });
        socket.end();
      }
    );
    socket.on("error", (err) => resolve({ valid: false, error: err.message }));
    socket.on("timeout", () => {
      socket.destroy();
      resolve({ valid: false, error: "TLS handshake timed out" });
    });
  });
}

async function safeFetch(
  url: string,
  ctx?: NetContext,
  timeoutMs = 12_000,
  maxBodyChars = MAX_BODY_CHARS
): Promise<{ status: number; body: string } | null> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    await pace(ctx);
    const res = await fetch(
      url,
      withNet(ctx, {
        redirect: "follow",
        signal: controller.signal,
        headers: BROWSER_HEADERS,
      })
    );
    const body = (await res.text()).slice(0, maxBodyChars);
    return { status: res.status, body };
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

// Analyze the HTML body for passive client-side security signals.
function analyzeBody(body: string, isHttps: boolean): string[] {
  const notes: string[] = [];
  const forms = body.match(/<form[\s\S]*?<\/form>/gi) ?? [];
  const passwordInputs = /<input[^>]*type=["']?password/i.test(body);
  if (forms.length) {
    notes.push(`Found ${forms.length} <form> element(s).`);
    const hasCsrf = forms.some((f) => /name=["'](csrf|_token|authenticity_token|__requestverificationtoken)/i.test(f));
    if (!hasCsrf) notes.push("No obvious CSRF/anti-forgery token field detected in forms.");
    const postForm = forms.some((f) => /method=["']?post/i.test(f));
    if (passwordInputs && !isHttps) notes.push("Password input served over cleartext HTTP.");
    if (postForm) notes.push("Form uses POST (verify CSRF protection server-side).");
  }
  const inlineHandlers = body.match(/\son(click|error|load|mouseover)=/gi) ?? [];
  if (inlineHandlers.length > 5) notes.push(`${inlineHandlers.length} inline event handlers (weaker CSP posture).`);
  if (isHttps) {
    const mixed = body.match(/(?:src|href)=["']http:\/\/[^"']+/gi) ?? [];
    if (mixed.length) notes.push(`${mixed.length} mixed-content resource(s) loaded over http on an https page.`);
  }
  const generators = body.match(/<meta[^>]*name=["']generator["'][^>]*>/gi) ?? [];
  if (generators[0]) notes.push(`Generator meta tag exposes tech: ${generators[0].slice(0, 120)}`);
  return notes;
}

/** Passive review of file-upload forms and accept= filters (php blocked but phtml allowed, etc.). */
function analyzeUploadSurfaces(body: string): string[] {
  const notes: string[] = [];
  const forms = body.match(/<form[\s\S]*?<\/form>/gi) ?? [];
  const fileInputs = body.match(/<input[^>]*type=["']?file["']?[^>]*>/gi) ?? [];

  if (fileInputs.length === 0 && !forms.some((f) => /enctype=["']multipart\/form-data/i.test(f))) {
    return notes;
  }

  notes.push(
    `File upload surface detected: ${fileInputs.length} <input type="file"> and ${forms.filter((f) => /enctype=["']multipart\/form-data/i.test(f)).length} multipart form(s).`
  );

  for (const input of fileInputs) {
    const acceptMatch = input.match(/accept=["']([^"']+)["']/i);
    if (!acceptMatch) {
      notes.push(
        "File input has no accept= attribute — browser allows any type. Server must enforce a strict allowlist (blocking only .php is insufficient; also block .phtml, .php5, .phar, double extensions)."
      );
      continue;
    }
    const accept = acceptMatch[1];
    notes.push(`File input accept="${accept.slice(0, 120)}"`);
    const gaps = findAcceptBypassGaps(accept);
    if (gaps.length) {
      notes.push(
        `Accept filter may be bypassable: dangerous extensions not clearly restricted include ${gaps.slice(0, 8).join(", ")}. Classic gap: block .php but allow .phtml/.php5/.phar (web-shell upload).`
      );
    } else {
      notes.push(
        "Client-side accept= looks like a restrictive allowlist — confirm the same allowlist is enforced server-side (client filters are trivial to bypass)."
      );
    }
  }

  for (const form of forms) {
    if (!/enctype=["']multipart\/form-data/i.test(form) && /type=["']?file/i.test(form)) {
      notes.push("Form contains a file input but is missing enctype=multipart/form-data (uploads may fail or be mis-handled).");
    }
  }

  return notes;
}

const COMMON_UPLOAD_PATHS = [
  "/upload",
  "/uploads",
  "/file/upload",
  "/files/upload",
  "/api/upload",
  "/api/files",
  "/admin/upload",
  "/media/upload",
  "/wp-admin/async-upload.php",
  "/cgi-bin/upload",
];

// Common CGI endpoints to actively probe for Shellshock even if not linked.
const COMMON_CGI_PATHS = [
  "/cgi-bin/",
  "/cgi-bin/test.cgi",
  "/cgi-bin/test-cgi",
  "/cgi-bin/status",
  "/cgi-bin/hello.cgi",
  "/cgi-bin/index.cgi",
  "/cgi-bin/admin.cgi",
  "/cgi-bin/login.cgi",
  "/cgi-sys/entropysearch.cgi",
  "/cgi-sys/defaultwebpage.cgi",
  "/cgi-bin/php",
  "/cgi-bin/php-cgi",
];

/** Path looks like it could be served by a CGI handler (Shellshock surface). */
function looksLikeCgi(pathname: string): boolean {
  return /\/cgi-bin\/|\/cgi-sys\/|\.(cgi|sh|pl)(?:$|\?)/i.test(pathname);
}

interface ProbeResult {
  xss: string[];
  sqli: string[];
  uploads: string[];
  attempts: number;
  postAttempts: number;
}

interface CanaryResult {
  ssti: string[];
  xxe: string[];
  nosql: string[];
  prototype: string[];
  attempts: number;
}

type FormTarget = {
  action: string;
  method: "GET" | "POST";
  fields: string[];
};

function bodyFingerprint(body: string): { len: number; statusHint: string } {
  return { len: body.length, statusHint: body.slice(0, 200).replace(/\s+/g, " ") };
}

// Discover injectable-looking query params from the URL and linked forms/links in HTML.
function discoverParams(target: URL, html: string, maxParams = 4): string[] {
  const found = new Set<string>(Array.from(target.searchParams.keys()));
  const defaults = [
    "id",
    "q",
    "search",
    "query",
    "page",
    "user",
    "uid",
    "item",
    "cat",
    "category",
    "sort",
    "order",
    "filter",
    "keyword",
    "ref",
  ];
  for (const name of defaults) found.add(name);

  for (const m of html.matchAll(/<input[^>]*name=["']([^"']+)["']/gi)) found.add(m[1]);
  for (const m of html.matchAll(/<select[^>]*name=["']([^"']+)["']/gi)) found.add(m[1]);
  for (const m of html.matchAll(/[?&]([a-zA-Z_][\w-]{0,40})=([^&#"'\s]*)/g)) found.add(m[1]);

  const existing = Array.from(target.searchParams.keys());
  const rest = Array.from(found).filter((p) => !existing.includes(p));
  return [...existing, ...rest].slice(0, maxParams);
}

function extractForms(html: string, base: URL): FormTarget[] {
  const out: FormTarget[] = [];
  const forms = html.match(/<form[\s\S]*?<\/form>/gi) ?? [];
  for (const form of forms.slice(0, 12)) {
    if (/enctype=["']multipart\/form-data/i.test(form)) continue; // never POST files
    const actionRaw = form.match(/action=["']([^"']*)["']/i)?.[1] ?? base.pathname;
    const method = /method=["']post["']/i.test(form) ? "POST" : "GET";
    const actionUrl = normalizeSameOriginUrl(actionRaw || base.pathname, base);
    if (!actionUrl) continue;
    const fields = [
      ...Array.from(form.matchAll(/<(?:input|textarea|select)[^>]*name=["']([^"']+)["']/gi)).map((m) => m[1]),
    ].filter((n) => !/^(csrf|_token|authenticity_token|__requestverificationtoken)$/i.test(n));
    if (!fields.length) continue;
    out.push({ action: actionUrl, method, fields: fields.slice(0, 8) });
  }
  return out;
}

function extractApiHints(html: string, base: URL): string[] {
  const out = new Set<string>();
  for (const m of html.matchAll(/["'`](\/(?:api|v1|v2|graphql)[^"'`\s]{0,120})["'`]/gi)) {
    const n = normalizeSameOriginUrl(m[1], base);
    if (n) out.add(n);
  }
  for (const m of html.matchAll(/fetch\(\s*["'`]([^"'`]{3,160})["'`]/gi)) {
    const n = normalizeSameOriginUrl(m[1], base);
    if (n) out.add(n);
  }
  return Array.from(out).slice(0, 20);
}

const SKIP_PATH_EXT =
  /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|mp4|webm|pdf|zip|gz|tgz|rar|7z|mp3|wav|avi|mov)(?:\?|$)/i;

function normalizeSameOriginUrl(href: string, base: URL): string | null {
  try {
    const u = new URL(href, base);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    if (u.hostname !== base.hostname) return null;
    if (SKIP_PATH_EXT.test(u.pathname)) return null;
    if (u.pathname.startsWith("/_next/") || u.pathname.startsWith("/static/")) return null;
    u.hash = "";
    ["utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid"].forEach((k) =>
      u.searchParams.delete(k)
    );
    return u.toString();
  } catch {
    return null;
  }
}

function extractSameOriginLinks(html: string, base: URL): string[] {
  const out = new Set<string>();
  for (const m of html.matchAll(/href=["']([^"'#]+)["']/gi)) {
    const n = normalizeSameOriginUrl(m[1], base);
    if (n) out.add(n);
  }
  for (const m of html.matchAll(/action=["']([^"']+)["']/gi)) {
    const n = normalizeSameOriginUrl(m[1], base);
    if (n) out.add(n);
  }
  return Array.from(out);
}

type CrawledPage = {
  url: string;
  status: number;
  body: string;
  depth: number;
  title: string | null;
  hasForm: boolean;
  hasQuery: boolean;
  hasUpload: boolean;
};

function pageProbeScore(p: CrawledPage): number {
  let score = 0;
  const params = pageParamNames(p.url);
  const hasInjectable = params.some((n) => INJECTABLE_PARAM.test(n));
  // A page whose only query params are redirect/CSRF noise (Login.asp?RetURL=…)
  // is not an injection target — don't let it outrank a real ?id= endpoint.
  const onlyNoise = params.length > 0 && params.every((n) => NOISE_PARAM.test(n));
  if (p.hasQuery) score += onlyNoise ? 10 : 40;
  if (p.hasForm) score += 30;
  if (p.hasUpload) score += 25;
  if (hasInjectable) score += 35; // classic injectable identifier (id=, cat=, item=…)
  if (/search|query|login|signin|admin|product|item|cart|api|user|id=/i.test(p.url)) score += 20;
  if (p.depth === 0) score += 50; // seed always preferred
  if (p.status >= 400) score -= 100;
  return score;
}

/**
 * Collapse near-duplicate URLs that share a path + the same set of param KEYS
 * (e.g. Login.asp?RetURL=A vs …?RetURL=B, or showforum.asp?id=0/1/2). Probing one
 * representative per shape frees the tight probe budget for distinct endpoints
 * instead of spending all of it on many copies of the same page — the bug that
 * let a blatant ?id= SQLi slip past selection on forum/CMS-style sites.
 */
function pageShapeKey(url: string): string {
  try {
    const u = new URL(url);
    const keys = Array.from(u.searchParams.keys())
      .map((k) => k.toLowerCase())
      .sort();
    return `${u.pathname.toLowerCase()}?${keys.join("&")}`;
  } catch {
    return url;
  }
}

function dedupeByShape(pages: CrawledPage[]): CrawledPage[] {
  const seen = new Set<string>();
  const out: CrawledPage[] = [];
  for (const p of pages) {
    const key = pageShapeKey(p.url);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(p);
  }
  return out;
}

/** Pick the query param most worth handing to SQLMap: a classic injectable id
 *  first, then any non-noise param, and only then the first key as a fallback. */
function pickSqlmapParam(keys: string[]): string | undefined {
  return (
    keys.find((k) => INJECTABLE_PARAM.test(k)) ||
    keys.find((k) => !NOISE_PARAM.test(k)) ||
    keys[0]
  );
}

// Numeric identifier params are the classic SQLi sweet spot; SQLMap confirms
// these fastest and most reliably.
const NUMERIC_ID_PARAM =
  /^(id|pid|cat|catid|cid|itemid|threadid|forumid|productid|prod|uid|userid|newsid|articleid|postid|gid|sid|no|num|page|pageid)$/i;

/**
 * Rank a candidate for SQLMap. The sidecar runs SQLMap on the single highest
 * value target, so ordering matters: a numeric ?id= beats a file-path ?item=
 * (which is a path-traversal/LFI surface, not SQL) and redirect/CSRF params.
 */
function sqlmapPriority(param: string | undefined, value: string | null): number {
  if (!param) return 0;
  if (NOISE_PARAM.test(param)) return -100;
  let p = INJECTABLE_PARAM.test(param) ? 50 : 10;
  if (NUMERIC_ID_PARAM.test(param)) p += 40;
  if (value && /^\d+$/.test(value)) p += 30; // numeric baseline value → arithmetic/id context
  // A value that looks like a file path points at LFI/path handling, not SQL.
  if (value && /[/\\]|\.(html?|aspx?|php|jsp|txt|xml|json)$/i.test(value)) p -= 60;
  return p;
}

/**
 * Breadth-first same-origin crawl starting at seed. Non-destructive GET only.
 * Returns the seed page plus discovered in-site URLs (capped).
 */
async function crawlSameOrigin(
  seed: URL,
  seedBody: string,
  seedStatus: number,
  depthCfg: ScanDepth,
  ctx?: NetContext
): Promise<CrawledPage[]> {
  const seedUrl = seed.toString();
  const queue: { url: string; depth: number }[] = [{ url: seedUrl, depth: 0 }];
  const seen = new Set<string>([seedUrl]);
  const pages: CrawledPage[] = [];

  const seedTitle = seedBody.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]?.trim() || null;
  pages.push({
    url: seedUrl,
    status: seedStatus,
    body: seedBody,
    depth: 0,
    title: seedTitle,
    hasForm: /<form[\s\S]*?<\/form>/i.test(seedBody),
    hasQuery: seed.search.length > 1,
    hasUpload: /<input[^>]*type=["']?file/i.test(seedBody),
  });

  const seedLinks = [
    ...extractSameOriginLinks(seedBody, seed),
    ...extractApiHints(seedBody, seed),
  ];
  // SPA shells / bot walls often expose almost no in-site links. Seed a small
  // set of common paths so there is attack surface to probe.
  if (seedLinks.length < 4) {
    for (const path of COMMON_SEED_PATHS) {
      const u = normalizeSameOriginUrl(path, seed);
      if (u) seedLinks.push(u);
    }
  }
  for (const link of seedLinks) {
    if (!seen.has(link)) {
      seen.add(link);
      queue.push({ url: link, depth: 1 });
    }
  }

  // Crawl level by level: fetch each frontier concurrently. Sequential fetching
  // made wall-clock time purely additive (60 pages x TTFB), which dominated the
  // scan budget on slower sites for no benefit — these are independent GETs.
  // Paced scans stay at width 1 so the request pattern remains polite.
  const width = ctx && ctx.delayMs > 0 ? 1 : Math.min(CRAWL_CONCURRENCY, depthCfg.crawlMaxPages);
  while (queue.length && pages.length < depthCfg.crawlMaxPages) {
    const room = depthCfg.crawlMaxPages - pages.length;
    const frontier: { url: string; depth: number }[] = [];
    while (queue.length && frontier.length < Math.min(width, room)) {
      const next = queue.shift()!;
      if (next.url === seedUrl) continue;
      if (next.depth > depthCfg.crawlMaxDepth) continue;
      frontier.push(next);
    }
    if (!frontier.length) break;

    const fetchedPages = await mapLimit(frontier, width, async (next) => {
      try {
        await assertPublicUrl(next.url);
      } catch {
        return null;
      }
      const fetched = await safeFetch(next.url, ctx);
      if (!fetched) return null;
      const pageUrl = new URL(next.url);
      const title = fetched.body.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]?.trim() || null;
      return {
        url: next.url,
        status: fetched.status,
        body: fetched.body,
        depth: next.depth,
        title,
        hasForm: /<form[\s\S]*?<\/form>/i.test(fetched.body),
        hasQuery: pageUrl.search.length > 1,
        hasUpload: /<input[^>]*type=["']?file/i.test(fetched.body),
      } satisfies CrawledPage;
    });

    // Link discovery must stay ordered: later levels depend on these bodies.
    for (let i = 0; i < frontier.length; i++) {
      const page = fetchedPages[i];
      if (!page) continue;
      pages.push(page);
      const parentDepth = frontier[i]!.depth;
      if (parentDepth < depthCfg.crawlMaxDepth && page.status < 400) {
        const pageUrl = new URL(page.url);
        const more = [
          ...extractSameOriginLinks(page.body, pageUrl),
          ...extractApiHints(page.body, pageUrl),
        ];
        for (const link of more) {
          if (!seen.has(link) && seen.size < depthCfg.crawlMaxPages * 4) {
            seen.add(link);
            queue.push({ url: link, depth: parentDepth + 1 });
          }
        }
      }
    }
  }

  return pages;
}

async function safePost(
  url: string,
  body: string,
  ctx?: NetContext
): Promise<{ status: number; body: string; ms: number } | null> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12_000);
  const t0 = Date.now();
  try {
    await pace(ctx);
    const res = await fetch(
      url,
      withNet(ctx, {
        method: "POST",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          ...BROWSER_HEADERS,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body,
      })
    );
    const text = (await res.text().catch(() => "")).slice(0, MAX_BODY_CHARS);
    return { status: res.status, body: text, ms: Date.now() - t0 };
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

async function safePostXml(
  url: string,
  xml: string,
  ctx?: NetContext
): Promise<{ status: number; body: string; ms: number } | null> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12_000);
  const t0 = Date.now();
  try {
    await pace(ctx);
    const res = await fetch(
      url,
      withNet(ctx, {
        method: "POST",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          ...BROWSER_HEADERS,
          "Content-Type": "application/xml",
          Accept: "application/xml, text/xml, text/html, application/json, */*",
        },
        body: xml,
      })
    );
    const text = (await res.text().catch(() => "")).slice(0, MAX_BODY_CHARS);
    return { status: res.status, body: text, ms: Date.now() - t0 };
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

// Safe injection canaries on the seed page. Arithmetic/template evaluation,
// one local-entity XML parse, an operator-style query pair, and a reflection
// marker. Never external DTD/file reads, commands or writes.
async function canaryProbes(
  target: URL,
  baselineBody: string,
  baselineStatus: number,
  ctx?: NetContext
): Promise<CanaryResult> {
  const result: CanaryResult = { ssti: [], xxe: [], nosql: [], prototype: [], attempts: 0 };
  const params = discoverParams(target, baselineBody, 2);
  const budget = 9;
  for (const param of params) {
    if (result.attempts >= budget) break;
    const baseVal = target.searchParams.get(param) ?? "1";

    const ssti = sstiCanary();
    if (!baselineBody.includes(ssti.products[0]!)) {
      const sstiUrl = new URL(target.toString());
      sstiUrl.searchParams.set(param, ssti.payload);
      const res = await safeFetch(sstiUrl.toString(), ctx);
      result.attempts++;
      if (res && sstiEvaluated(res.body, ssti)) {
        result.ssti.push(
          `Parameter "${param}" — arithmetic template canary ${ssti.seed}*7 evaluated to ${ssti.products[0]} (server-side template evaluation; no commands or file reads).`
        );
      }
    }

    if (result.attempts < budget) {
      const proto = protoCanary();
      const protoUrl = new URL(target.toString());
      for (const [key, value] of proto.params) protoUrl.searchParams.set(key, value);
      const res = await safeFetch(protoUrl.toString(), ctx);
      result.attempts++;
      if (res && protoReflected(res.body, proto, baselineBody)) {
        result.prototype.push(
          `Parameter "${param}" — prototype-style parameter marker reflected at ${protoUrl.pathname}. This proves marker reflection, not prototype mutation.`
        );
      }
    }

    if (result.attempts + 2 <= budget) {
      const pair = noSqlPair();
      const neUrl = new URL(target.toString());
      const eqUrl = new URL(target.toString());
      neUrl.searchParams.set(param, baseVal);
      eqUrl.searchParams.set(param, baseVal);
      neUrl.searchParams.set(`${param}[${pair.neKey}]`, pair.canary);
      eqUrl.searchParams.set(`${param}[${pair.eqKey}]`, pair.canary);
      const [neRes, eqRes] = await Promise.all([
        safeFetch(neUrl.toString(), ctx),
        safeFetch(eqUrl.toString(), ctx),
      ]);
      result.attempts += 2;
      if (
        neRes &&
        eqRes &&
        baselineStatus === neRes.status &&
        noSqlLikely(neRes.body.length, eqRes.body.length, baselineBody.length, neRes.status, eqRes.status)
      ) {
        result.nosql.push(
          `Parameter "${param}" — operator-style query pair ($ne vs $eq) changed response size (${neRes.body.length}B vs ${eqRes.body.length}B). Heuristic only; no data extraction.`
        );
      }
    }
  }

  if (result.attempts < budget) {
    const form = extractForms(baselineBody, target).find((f) => f.method === "POST");
    if (form) {
      const xxe = xxeCanary();
      const res = await safePostXml(form.action, xxe.xml, ctx);
      result.attempts++;
      if (res && xxeEvaluated(res.body, xxe)) {
        result.xxe.push(
          `POST ${form.action} — local XML entity expanded (${xxe.marker}). No external DTD, network entity or file URL was used.`
        );
      }
    }
  }
  return result;
}

// Non-destructive active probes: GET + urlencoded POST forms. No file uploads.
async function activeProbes(
  target: URL,
  baselineBody: string,
  baselineStatus: number,
  maxAttempts = MAX_PROBE_REQUESTS,
  maxParams = 4,
  ctx?: NetContext,
  aggressive = false
): Promise<ProbeResult> {
  const result: ProbeResult = { xss: [], sqli: [], uploads: [], attempts: 0, postAttempts: 0 };
  const testParams = discoverParams(target, baselineBody, maxParams);
  const baselineFp = bodyFingerprint(baselineBody);
  // Aggressive mode doubles the per-page probe budget (more params/payloads
  // exercised) without touching the polite-pacing configuration.
  const budget = Math.max(4, Math.min(maxAttempts, MAX_PROBE_REQUESTS)) * (aggressive ? 2 : 1);

  const marker = `sqz${Math.random().toString(36).slice(2, 7)}`;
  const xssPayloads = [`${marker}<svg/onload=1>`, `${marker}"><img src=x onerror=1>`];

  for (const param of testParams) {
    if (result.attempts >= budget) break;

    // Reflected XSS probe (multiple payloads).
    for (const xssPayload of xssPayloads) {
      if (result.attempts >= budget) break;
      const xssUrl = new URL(target.toString());
      xssUrl.searchParams.set(param, xssPayload);
      const xssRes = await safeFetch(xssUrl.toString(), ctx);
      result.attempts++;
      if (xssRes && xssRes.body.includes(xssPayload)) {
        result.xss.push(
          `Parameter "${param}" reflects unencoded input (payload returned verbatim) — likely reflected XSS.`
        );
        break;
      } else if (xssRes && xssRes.body.includes(marker) && !xssRes.body.includes("<svg") && !xssRes.body.includes("<img")) {
        result.xss.push(
          `Parameter "${param}" reflects input but appears to encode angle brackets (marker present, payload encoded).`
        );
      }
    }

    // Error-based + boolean SQLi probes.
    let sizeDeltaLine: string | null = null;
    for (const payload of SQLI_PAYLOADS) {
      if (result.attempts >= budget) break;
      const sqlUrl = new URL(target.toString());
      const baseVal = target.searchParams.get(param) ?? "1";
      sqlUrl.searchParams.set(param, `${baseVal}${payload.value}`);
      const sqlRes = await safeFetch(sqlUrl.toString(), ctx);
      result.attempts++;
      if (!sqlRes) continue;

      const sig = SQL_ERROR_SIGNATURES.find((re) => re.test(sqlRes.body) && !re.test(baselineBody));
      if (sig) {
        result.sqli.push(
          `Parameter "${param}" — error-based SQLi indicator with payload [${payload.name}]: database error signature matched (${sig.source.slice(0, 60)}).`
        );
        break; // one confirmed error hit per param is enough
      }

      // Boolean / content-length anomaly (heuristic, not definitive).
      const delta = Math.abs(sqlRes.body.length - baselineFp.len);
      const statusShift = sqlRes.status !== baselineStatus && sqlRes.status >= 500;
      if (statusShift) {
        result.sqli.push(
          `Parameter "${param}" — SQLi heuristic: payload [${payload.name}] caused HTTP ${sqlRes.status} (baseline ${baselineStatus}).`
        );
        break;
      }
      // Held pending: a bare size shift is render noise (verified on VSL
      // funnels) — it only becomes a finding when the boolean pair diverges.
      if (!sizeDeltaLine && delta > Math.max(800, baselineFp.len * 0.35) && /or-true|union/i.test(payload.name)) {
        sizeDeltaLine = `Parameter "${param}" — SQLi heuristic: payload [${payload.name}] changed response size by ${delta} bytes vs baseline (boolean-confirmed below).`;
      }
    }

    // Boolean true vs false comparison: always runs when a size-delta candidate
    // is pending (it is what confirms or rejects it) and opportunistically
    // otherwise. A size shift WITHOUT boolean divergence is dropped.
    if ((sizeDeltaLine || result.attempts + 2 <= budget) && !result.sqli.some((s) => s.includes(`"${param}"`))) {
      const trueUrl = new URL(target.toString());
      const falseUrl = new URL(target.toString());
      const baseVal = target.searchParams.get(param) ?? "1";
      trueUrl.searchParams.set(param, `${baseVal}' AND '1'='1`);
      falseUrl.searchParams.set(param, `${baseVal}' AND '1'='2`);
      const [tRes, fRes] = await Promise.all([safeFetch(trueUrl.toString(), ctx), safeFetch(falseUrl.toString(), ctx)]);
      result.attempts += 2;
      if (tRes && fRes) {
        const tLen = tRes.body.length;
        const fLen = fRes.body.length;
        const spread = Math.abs(tLen - fLen);
        // True-case closer to baseline than false-case suggests boolean SQLi.
        if (
          spread > Math.max(400, baselineFp.len * 0.2) &&
          Math.abs(tLen - baselineFp.len) < Math.abs(fLen - baselineFp.len)
        ) {
          result.sqli.push(
            sizeDeltaLine ??
              `Parameter "${param}" — boolean SQLi indicator: AND '1'='1' response (~${tLen}B) differs from AND '1'='2' (~${fLen}B) relative to baseline (~${baselineFp.len}B).`
          );
        }
      }
    }

    // Time-delay SQLi heuristic — control-timed. A fixed threshold flags slow
    // WordPress/Cloudflare sites, so measure a SLEEP(0) control right before the
    // SLEEP(3) probe and require a >=2000ms delta (the probe must also be >=2500ms).
    if (result.attempts + 2 <= budget && !result.sqli.some((s) => s.includes(`"${param}"`))) {
      const baseVal = target.searchParams.get(param) ?? "1";
      const timed = async (payload: string) => {
        const u = new URL(target.toString());
        u.searchParams.set(param, `${baseVal}${payload}`);
        const t0 = Date.now();
        const res = await safeFetch(u.toString(), ctx);
        result.attempts++;
        return { res, ms: Date.now() - t0 };
      };
      const ctrl = await timed("' AND SLEEP(0)-- ");
      if (ctrl.res) {
        const sleep = await timed("' AND SLEEP(3)-- ");
        if (sleep.res && sleep.ms - ctrl.ms >= 2000 && sleep.ms >= 2500) {
          result.sqli.push(
            `Parameter "${param}" — time-based SQLi indicator (control-confirmed): SLEEP(3) ${sleep.ms}ms vs SLEEP(0) control ${ctrl.ms}ms (delta ${sleep.ms - ctrl.ms}ms).`
          );
        }
        // Aggressive mode: PostgreSQL / MSSQL probes, same control-relative check.
        if (aggressive && !result.sqli.some((s) => s.includes(`"${param}"`)) && result.attempts + 2 <= budget) {
          const pg = await timed("'; SELECT pg_sleep(3)-- ");
          if (pg.res && pg.ms - ctrl.ms >= 2000 && pg.ms >= 2500) {
            result.sqli.push(
              `Parameter "${param}" — time-based SQLi indicator (PostgreSQL, control-confirmed): pg_sleep(3) ${pg.ms}ms vs control ${ctrl.ms}ms (delta ${pg.ms - ctrl.ms}ms).`
            );
          } else if (result.attempts + 1 <= budget) {
            const msx = await timed("'; WAITFOR DELAY '0:0:3'-- ");
            if (msx.res && msx.ms - ctrl.ms >= 2000 && msx.ms >= 2500) {
              result.sqli.push(
                `Parameter "${param}" — time-based SQLi indicator (MSSQL, control-confirmed): WAITFOR DELAY ${msx.ms}ms vs control ${ctrl.ms}ms (delta ${msx.ms - ctrl.ms}ms).`
              );
            }
          }
        }
      }
    }
  }

  // POST form probing (urlencoded only — never multipart/file uploads).
  const forms = extractForms(baselineBody, target);
  for (const form of forms.slice(0, 4)) {
    if (result.attempts + result.postAttempts >= budget) break;
    if (form.method !== "POST") continue;
    const field = form.fields.find((f) => /q|search|query|id|name|user|email|message|comment/i.test(f)) || form.fields[0];
    if (!field) continue;
    const markerPost = `psz${Math.random().toString(36).slice(2, 7)}`;
    const xssVal = `${markerPost}<svg/onload=1>`;
    const params = new URLSearchParams();
    for (const f of form.fields) params.set(f, f === field ? xssVal : "test");
    const postRes = await safePost(form.action, params.toString(), ctx);
    result.postAttempts++;
    result.attempts++;
    if (postRes?.body.includes(xssVal)) {
      result.xss.push(
        `POST form ${form.action} field "${field}" reflects unencoded input — likely reflected XSS via POST.`
      );
    }
    if (result.attempts >= budget) break;
    const sqlParams = new URLSearchParams();
    for (const f of form.fields) sqlParams.set(f, f === field ? "1'" : "test");
    const sqlPost = await safePost(form.action, sqlParams.toString(), ctx);
    result.postAttempts++;
    result.attempts++;
    if (sqlPost) {
      const sig = SQL_ERROR_SIGNATURES.find((re) => re.test(sqlPost.body));
      if (sig) {
        result.sqli.push(
          `POST form ${form.action} field "${field}" — error-based SQLi indicator (signature matched).`
        );
      }
    }
  }

  // Upload path / extension exposure (GET only — never POSTs a shell).
  if (result.attempts + 4 <= budget) {
    const origin = `${target.protocol}//${target.host}`;
    for (const path of COMMON_UPLOAD_PATHS.slice(0, 4)) {
      if (result.attempts >= budget) break;
      const res = await safeFetch(`${origin}${path}`, ctx);
      result.attempts++;
      if (!res) continue;
      if (res.status >= 200 && res.status < 400) {
        const looksUpload =
          /type=["']?file|multipart\/form-data|upload|choose file|drop files/i.test(res.body) ||
          res.status === 200;
        if (looksUpload && /type=["']?file|multipart\/form-data|upload/i.test(res.body)) {
          result.uploads.push(
            `Upload-related endpoint reachable at ${path} (HTTP ${res.status}). Review server-side type allowlists — blocking only .php often leaves .phtml/.php5/.phar executable.`
          );
        }
      }
    }

    // Probe whether sample shell-like filenames are mentioned/accepted in query reflections (non-upload).
    for (const sample of BYPASS_EXTENSION_SAMPLES.slice(0, 4)) {
      if (result.attempts >= budget) break;
      const probe = new URL(target.toString());
      probe.searchParams.set("file", sample);
      probe.searchParams.set("filename", sample);
      probe.searchParams.set("upload", sample);
      const res = await safeFetch(probe.toString(), ctx);
      result.attempts++;
      if (!res) continue;
      if (res.body.includes(sample) && !baselineBody.includes(sample)) {
        result.uploads.push(
          `Filename parameter reflects "${sample}" — if this feeds an upload/storage path, extension bypass / path traversal risk exists. Enforce server-side allowlists and store uploads outside the web root with randomized names.`
        );
        break;
      }
    }
  }

  return result;
}

export interface WebScanInput {
  url: string;
  authorized: boolean;
  // When false, only passive checks run (headers, cookies, TLS, HTML review).
  activeTests?: boolean;
  /** Deeper crawl/probes + Nuclei/SQLMap (authorized deep scans). */
  deep?: boolean;
  /** Custom headers, rate limiting, proxy rotation for authorized testing. */
  net?: NetOptions;
  /** Aggressive mode: bigger bursts, full payload set, credential + SMTP enumeration. */
  aggressive?: boolean;
}

export async function scanWebsite({
  url,
  authorized,
  activeTests = true,
  deep = false,
  net,
  aggressive = false,
}: WebScanInput): Promise<AnalysisResult> {
  if (!authorized) {
    throw new Error("You must confirm you are authorized to scan this target.");
  }
  let depthCfg = deep || activeTests ? DEPTH_DEEP : DEPTH_STANDARD;
  const ctx = createNetContext(net);
  // Rate limiting adds a delay to every request; shrink the crawl/probe budget
  // so a paced scan still finishes inside the wall-clock window.
  if (ctx.delayMs > 0) {
    depthCfg = {
      ...depthCfg,
      crawlMaxPages: Math.min(depthCfg.crawlMaxPages, 25),
      crawlMaxDepth: Math.min(depthCfg.crawlMaxDepth, 3),
      maxProbePages: Math.min(depthCfg.maxProbePages, 8),
    };
  }
  try {
    return await runWebsiteScan({ url, activeTests, deep, aggressive, depthCfg, ctx, net });
  } finally {
    await closeNetContext(ctx);
  }
}

async function runWebsiteScan({
  url,
  activeTests,
  deep,
  aggressive = false,
  depthCfg,
  ctx,
  net,
}: {
  url: string;
  activeTests: boolean;
  deep: boolean;
  aggressive?: boolean;
  depthCfg: ScanDepth;
  ctx: NetContext;
  net?: NetOptions;
}): Promise<AnalysisResult> {
  const target = await assertPublicUrl(url);

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15_000);
  let response: Response;
  let body = "";
  try {
    await pace(ctx);
    response = await fetch(
      target.toString(),
      withNet(ctx, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: BROWSER_HEADERS,
      })
    );
    body = (await response.text().catch(() => "")).slice(0, MAX_BODY_CHARS);
  } catch (e) {
    throw new Error(`Failed to reach target: ${(e as Error).message}`);
  } finally {
    clearTimeout(timeout);
  }

  const headers: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });

  const isHttps = target.protocol === "https:";
  const presentSecurity = SECURITY_HEADERS.filter((h) => h in headers);
  const missingSecurity = SECURITY_HEADERS.filter((h) => !(h in headers));
  const disclosures = DISCLOSURE_HEADERS.filter((h) => h in headers).map((h) => `${h}: ${headers[h]}`);

  const setCookie = response.headers.getSetCookie?.() ?? [];
  const cookieAnalysis = setCookie.map((c) => {
    const name = c.split("=")[0];
    return `${name} -> Secure=${/;\s*secure/i.test(c)} HttpOnly=${/;\s*httponly/i.test(c)} SameSite=${(c.match(/samesite=(\w+)/i)?.[1]) ?? "none"}`;
  });

  const tlsPort = Number(target.port) || 443;
  const tls = isHttps ? await inspectTls(target.hostname, tlsPort) : null;
  const heartbleed = isHttps ? await checkHeartbleed(target.hostname, tlsPort) : null;

  const location = headers["location"];
  const redirectNote = response.status >= 300 && response.status < 400 && location
    ? `Redirects (status ${response.status}) to: ${location}`
    : "No redirect on initial request.";

  const bodyNotes = analyzeBody(body, isHttps);
  const uploadNotes = analyzeUploadSurfaces(body);

  // Cloudflare / DataDome / PerimeterX challenge walls answer every request
  // with a static interstitial. Detect it once, up front: running SQLMap or a
  // deep crawl against a challenge page burns the entire time budget for zero
  // coverage and reports "timed out" instead of the real cause.
  const wall = detectChallengeWall(response.status, body, headers);

  // Harvest disclosure / contact channels (security.txt, mailto, contact pages)
  const contacts = await discoverWebsiteContacts(target, body);

  // Resolve landing URL (follow one redirect) so crawl starts on real content.
  let landTarget = target;
  let landBody = body;
  let landStatus = response.status;
  if (response.status >= 300 && response.status < 400 && location) {
    const followedUrl = await assertPublicUrl(new URL(location, target).toString()).catch(() => null);
    if (followedUrl) {
      const followed = await safeFetch(followedUrl.toString(), ctx);
      if (followed) {
        landTarget = followedUrl;
        landBody = followed.body;
        landStatus = followed.status;
      }
    }
  }
  // The landing page may itself be the challenge (common: 302 -> /cdn-cgi/...).
  const landWall = wall ?? detectChallengeWall(landStatus, landBody, headers);

  // Same-origin crawl from the seed — maps the site, then probes interesting pages.
  // Skipped entirely behind a challenge wall: every link resolves back to the
  // same interstitial, so crawling yields one page of nothing and costs minutes.
  let crawled: CrawledPage[] = [];
  if (!landWall && landStatus >= 200 && landStatus < 500) {
    crawled = await crawlSameOrigin(landTarget, landBody, landStatus, depthCfg, ctx);
  }
  if (!crawled.length) {
    crawled = [
      {
        url: landTarget.toString(),
        status: landStatus,
        body: landBody,
        depth: 0,
        title: landBody.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]?.trim() || null,
        hasForm: /<form[\s\S]*?<\/form>/i.test(landBody),
        hasQuery: landTarget.search.length > 1,
        hasUpload: /<input[^>]*type=["']?file/i.test(landBody),
      },
    ];
  }

  const probeTargets = dedupeByShape(
    [...crawled].sort((a, b) => pageProbeScore(b) - pageProbeScore(a))
  ).slice(0, depthCfg.maxProbePages);

  // Metadata-only API inventory: six known paths, no discovered endpoint called.
  const apiInventory = activeTests && !landWall
    ? await probeApiInventory(landTarget, ctx).catch(() => null)
    : null;

  // Firebase/Supabase config is often in inline JS or a small number of bundles.
  // Fetch at most two same-origin scripts and only probe public provider hosts.
  let baas = null;
  if (activeTests && !landWall) {
    // Vite/TanStack-style SPAs ship backend configs (Supabase/Firebase) inside
    // preloaded route chunks, which appear as <link rel="modulepreload"> — not
    // <script src>. Collect both, same-origin only, bounded.
    const BAAS_SCRIPT_CAP = 24;
    const scriptUrls: string[] = [];
    const addScript = (src: string) => {
      try {
        const url = new URL(src, landTarget);
        if (url.origin === landTarget.origin && !scriptUrls.includes(url.toString())) scriptUrls.push(url.toString());
      } catch {
        /* malformed script URL */
      }
    };
    for (const match of landBody.matchAll(/<script[^>]+src=["']([^"']+\.js[^"']*)["']/gi)) {
      addScript(match[1]!);
      if (scriptUrls.length >= BAAS_SCRIPT_CAP) break;
    }
    for (const match of landBody.matchAll(/<link\b[^>]*>/gi)) {
      const tag = match[0];
      if (!/\brel=["'](?:module)?preload["']/i.test(tag)) continue;
      const href = tag.match(/\bhref=["']([^"']+\.js[^"']*)["']/i)?.[1];
      if (href) addScript(href);
      if (scriptUrls.length >= BAAS_SCRIPT_CAP) break;
    }
    const scriptBodies: string[] = [];
    for (const scriptUrl of scriptUrls) {
      const safe = await assertPublicUrl(scriptUrl).catch(() => null);
      if (!safe) continue;
      // Bundle bodies need a bigger cap than crawled pages: backend configs
      // (VITE_SUPABASE_URL etc.) can sit late in a large route chunk.
      const fetched = await safeFetch(safe.toString(), ctx, undefined, 300_000);
      if (fetched?.body) scriptBodies.push(fetched.body.slice(0, 300_000));
    }
    const configs = extractBaasConfigs([landBody, ...scriptBodies, ...crawled.map((p) => p.body)], landTarget);
    baas = configs.length ? await probeBaas(configs, ctx).catch(() => null) : null;
  }

  const canaries = activeTests && !landWall
    ? await canaryProbes(landTarget, landBody, landStatus, ctx).catch(() => null)
    : null;

  const probes: ProbeResult = { xss: [], sqli: [], uploads: [], attempts: 0, postAttempts: 0 };
  if (activeTests && !landWall) {
    // Probe pages concurrently: each page's probes are independent GET/POST
    // requests, so serialising them made wall time additive across pages.
    // Width 1 when politely pacing so the request pattern stays gentle.
    const probeWidth = ctx.delayMs > 0 ? 1 : PROBE_CONCURRENCY;
    const perPage = await mapLimit(probeTargets, probeWidth, async (page, i) => {
      if (page.status < 200 || page.status >= 400) return null;
      let pageUrl: URL;
      try {
        pageUrl = await assertPublicUrl(page.url);
      } catch {
        return null;
      }
      const budget = i === 0 ? depthCfg.probeBudgetSeed : depthCfg.probeBudgetPage;
      const pageProbes = await activeProbes(
        pageUrl,
        page.body,
        page.status,
        budget,
        depthCfg.maxParams,
        ctx,
        aggressive
      );
      return { page, pageProbes };
    });

    for (const entry of perPage) {
      if (!entry) continue;
      const { page, pageProbes } = entry;
      const tag = (line: string) => (line.includes(page.url) ? line : `[${page.url}] ${line}`);
      probes.xss.push(...pageProbes.xss.map(tag));
      probes.sqli.push(...pageProbes.sqli.map(tag));
      probes.uploads.push(...pageProbes.uploads.map(tag));
      probes.attempts += pageProbes.attempts;
      probes.postAttempts += pageProbes.postAttempts;
    }
  }

  const crawlMapLines = crawled.map((p) => {
    const flags = [
      p.hasForm ? "form" : null,
      p.hasQuery ? "query" : null,
      p.hasUpload ? "upload" : null,
      probeTargets.some((t) => t.url === p.url) ? "probed" : null,
    ]
      .filter(Boolean)
      .join(",");
    return `  [d${p.depth} ${p.status}${flags ? ` ${flags}` : ""}] ${p.url}${p.title ? ` — ${p.title.slice(0, 80)}` : ""}`;
  });

  const authProbe = await probeDefaultAuth({
    origin: target,
    landingHtml: landBody,
    activeTests,
    aggressive,
    net,
  });

  // WordPress REST user enumeration (cheap; runs with active tests). Slugs
  // feed credential attacks; leaked emails feed the email pipeline.
  const wpUsers = await probeWpUsers(target, ctx).catch(() => null);

  // WordPress plugin/theme version fingerprint + curated known-vulnerability
  // match + XML-RPC check (active tests only; bounded public GETs + one POST).
  const wpVulns = activeTests && !landWall
    ? await probeWpVulns(landTarget, [landBody, ...crawled.map((p) => p.body)], ctx).catch(() => null)
    : null;

  // Aggressive mode: SMTP VRFY/EXPN against the domain's mail exchanger for a
  // verified email list (bounded, read-only — no mail is sent).
  const smtpEnum = aggressive ? await enumerateSmtpUsers(target.hostname, target.hostname.replace(/^www\./i, "")).catch(() => null) : null;

  // NemesIIS (CVE-2026-142748): one-shot RCE proof on IIS/ASP.NET-Framework
  // targets (fingerprint-gated; the payload only sets a response header).
  const nemesiis = activeTests ? await probeNemesiis(target, ctx).catch(() => null) : null;

  // VSL/offer swipeability: video downloadability + copy/protection signals.
  const vsl = activeTests ? await probeVslSwipe(target, [landBody, ...crawled.map((p) => p.body)], ctx).catch(() => null) : null;

  // Cheap harvest probes: CouchDB, GraphQL introspection, db-admin panels;
  // wallet JSON-RPC in aggressive mode.
  const harvest = activeTests ? await probeHarvest(target, ctx, aggressive).catch(() => null) : null;

  // React2Shell (CVE-2025-55182): Next.js/RSC fingerprint + one-shot nonce RCE proof.
  const r2s =
    activeTests && !landWall && looksLikeNextAppRouter(landBody)
      ? await probeReact2Shell(landTarget, landBody, ctx).catch(() => null)
      : null;

  // Next.js surface: middleware auth-bypass differential (CVE-2025-29927) and
  // the image optimizer endpoint (enabled / remote-URL SSRF surface).
  const nextSurface =
    activeTests && !landWall && looksLikeNext([landBody, ...crawled.map((p) => p.body)].join("\n").slice(0, 1_500_000))
      ? await probeNextSurface(landTarget, landBody, ctx).catch(() => null)
      : null;

  // WordPress AI Engine MCP token exposure (CVE-2025-11749).
  const wpMcp = activeTests ? await probeWpMcp(target, ctx).catch(() => null) : null;

  // Grav CMS admin fingerprint (Twig SSTI sandbox bypass — authenticated).
  const grav = activeTests ? await probeGrav(target, ctx).catch(() => null) : null;

  // Apache Roller (CVE-2026-134176): unauth installer page-title OGNL
  // evaluation — cheap installer fingerprint, then one benign expression.
  const roller = activeTests && !landWall ? await probeRoller(target, ctx).catch(() => null) : null;

  // Admin panel / console fingerprint (Jenkins, Grafana, RabbitMQ, Tomcat,
  // Solr, YARN, etcd, Consul, MinIO) — bounded unauthenticated GET probes.
  const panels = activeTests && !landWall ? await probeAdminPanels(landTarget, ctx).catch(() => null) : null;

  // Build SQLMap candidate list from query URLs / POST forms
  const sqlmapCandidates: Array<{
    url: string;
    method?: "GET" | "POST";
    data?: string;
    param?: string;
    prio: number;
  }> = [];
  for (const page of probeTargets) {
    try {
      const u = new URL(page.url);
      if (u.searchParams.size > 0) {
        const param = pickSqlmapParam(Array.from(u.searchParams.keys()));
        const value = param ? u.searchParams.get(param) : null;
        sqlmapCandidates.push({
          url: page.url,
          method: "GET",
          param,
          prio: sqlmapPriority(param, value),
        });
      }
      const forms = extractForms(page.body, u);
      for (const form of forms.filter((f) => f.method === "POST").slice(0, 1)) {
        const field = form.fields[0];
        if (!field) continue;
        const data = new URLSearchParams();
        for (const f of form.fields) data.set(f, f === field ? "1" : "test");
        sqlmapCandidates.push({
          url: form.action,
          method: "POST",
          data: data.toString(),
          param: field,
          prio: sqlmapPriority(field, "1"),
        });
      }
    } catch {
      /* ignore */
    }
  }
  // The sidecar runs SQLMap on the top target only — rank so a genuine numeric
  // ?id= injection outranks path/redirect params instead of relying on crawl order.
  const sqlmapTargets = sqlmapCandidates
    .filter((c) => c.prio > -50)
    .sort((a, b) => b.prio - a.prio)
    .slice(0, 4)
    .map(({ prio: _prio, ...t }) => t);
  // Do NOT fall back to a bare GET homepage — SQLMap then probes headers (User-Agent)
  // and frequently false-positives on static Next.js pages with no query parameters.

  let toolFindings: FindingInput[] = [];
  let toolEvidence: string[] = [];
  if (activeTests && !landWall && (deep || depthCfg === DEPTH_DEEP)) {
    // If the built-in probe already flagged SQLi on the exact param SQLMap will
    // test, escalate SQLMap to thorough mode so it authoritatively confirms and
    // fingerprints the DBMS rather than giving up at the light default level.
    const topParam = sqlmapTargets[0]?.param;
    const sqlmapThorough = !!topParam && probes.sqli.some((s) => s.includes(`"${topParam}"`));
    const tools = await runExternalTools({
      seedUrl: landTarget.toString(),
      sqlmapTargets,
      headers: ctx.headers,
      rateLimit: ctx.delayMs > 0,
      proxy: pickProxy(ctx),
      sqlmapThorough,
    });
    toolEvidence = tools.evidenceLines;
    toolFindings = [...tools.nuclei.findings, ...tools.sqlmap.findings].map(
      ({ source: _s, ...f }) => f
    );
    // Surface a degraded Nuclei run as a visible finding so a clean-looking
    // "no CVEs" result isn't mistaken for coverage when the target was actually
    // unreachable / throttling and most template requests failed.
    if (tools.nuclei.degraded) {
      toolFindings.push({
        title: "Nuclei scan did not complete cleanly — coverage may be incomplete",
        severity: "INFO",
        category: "Scan Coverage",
        description:
          "The Nuclei known-vulnerability scan reported a high request-failure rate " +
          "(target unreachable, rate-limiting, or resetting connections), so the absence " +
          "of Nuclei findings in this run does not fully rule out template-detectable issues. " +
          "Re-run the scan when the target is stable.",
        evidence: tools.nuclei.note ?? null,
        remediation:
          "Re-run when the target is reachable and not rate-limiting; for fragile targets, lower the request rate.",
        references: [],
      });
    }
  } else {
    toolEvidence = [
      landWall
        ? `External tools skipped (${landWall.vendor} challenge wall — Nuclei/SQLMap would only test the interstitial).`
        : "External tools skipped (passive or shallow mode).",
    ];
  }

  // Shellshock (CVE-2014-6271 + related) — active CGI RCE probe.
  let shellshock: Awaited<ReturnType<typeof checkShellshock>> | null = null;
  if (activeTests && !landWall) {
    const cgiCandidates = new Set<string>();
    for (const p of crawled) {
      try {
        if (looksLikeCgi(new URL(p.url).pathname)) cgiCandidates.add(p.url);
      } catch {
        /* ignore */
      }
    }
    for (const path of COMMON_CGI_PATHS) {
      const u = await assertPublicUrl(new URL(path, landTarget).toString()).catch(() => null);
      if (u) cgiCandidates.add(u.toString());
    }
    shellshock = await checkShellshock(Array.from(cgiCandidates), { ctx });
  }

  // HTTP rate-limit presence (capped burst) — bill/abuse protection check.
  let rateLimitProbe: Awaited<ReturnType<typeof probeHttpRateLimit>> | null = null;
  if (activeTests) {
    const rlUrls = [landTarget.toString()];
    const alt = crawled.find(
      (p) => p.status >= 200 && p.status < 400 && p.url !== landTarget.toString()
    );
    if (alt) rlUrls.push(alt.url);
    rateLimitProbe = await probeHttpRateLimit({
      urls: rlUrls,
      ctx,
      ...(aggressive ? { burstCount: 64, burstGapMs: 30 } : {}),
    });
  }

  const contactBlock = hasUsefulContacts(contacts)
    ? formatContactEvidence(contacts)
    : "No clear owner/security contact channels found on checked pages.";

  const multiPageUploadNotes = crawled
    .filter((p) => p.hasUpload && p.url !== landTarget.toString())
    .flatMap((p) => analyzeUploadSurfaces(p.body).map((n) => `[${p.url}] ${n}`));

  const apiHints = extractApiHints(landBody, landTarget);

  // AI/LLM security layer: discover + probe first-party chat/assistant endpoints
  // (authorized deep scans only). Non-destructive canary probes — see llm-probe.ts.
  let llm: LlmProbeResult | null = null;
  if (activeTests && !landWall && (deep || depthCfg === DEPTH_DEEP)) {
    llm = await probeLlmSurface({
      origin: landTarget,
      landingHtml: landBody,
      pages: crawled.map((p) => ({ url: p.url, body: p.body })),
      apiHints,
      ctx,
    });
  }

  const evidence = `Target URL: ${target.toString()}
HTTP status: ${response.status}
Scheme: ${target.protocol.replace(":", "")}
Scan mode: ${deep || depthCfg === DEPTH_DEEP ? "DEEP" : "standard"}
${redirectNote}
${landWall ? `\n${challengeWallEvidence(landWall).join("\n")}\n` : ""}
Same-origin site crawl (max ${depthCfg.crawlMaxPages} pages, depth ${depthCfg.crawlMaxDepth}):
Pages mapped: ${crawled.length}
Pages selected for injection probes: ${probeTargets.length}
API/path hints from HTML/JS: ${apiHints.length ? apiHints.slice(0, 12).join(", ") : "(none)"}
${crawlMapLines.join("\n") || "  (none)"}

Present security headers (${presentSecurity.length}):
${presentSecurity.map((h) => `  ${h}: ${headers[h]}`).join("\n") || "  (none)"}

Missing security headers (${missingSecurity.length}):
${missingSecurity.map((h) => `  ${h}`).join("\n") || "  (none)"}

Information-disclosure headers:
${disclosures.map((d) => `  ${d}`).join("\n") || "  (none)"}

Set-Cookie flag analysis:
${cookieAnalysis.map((c) => `  ${c}`).join("\n") || "  (no cookies set)"}

TLS:
${tls ? `  valid=${tls.valid} protocol=${tls.protocol ?? "?"} issuer=${tls.issuer ?? "?"} expiresIn=${tls.daysUntilExpiry ?? "?"}d${tls.error ? ` error=${tls.error}` : ""}` : "  Not HTTPS - traffic is unencrypted."}
${heartbleed ? `  Heartbleed (CVE-2014-0160):\n${heartbleedEvidenceLine(tlsPort, heartbleed)}` : "  Heartbleed: not checked (not HTTPS)."}

HTML/client-side review (seed page):
${bodyNotes.map((n) => `  - ${n}`).join("\n") || "  (no notable client-side signals)"}

File upload / extension policy review:
${[...uploadNotes, ...multiPageUploadNotes, ...probes.uploads].map((n) => `  - ${n}`).join("\n") || "  (no file upload surfaces detected)"}

Owner / security contact channels (for coordinated disclosure if vulns are reported):
${contactBlock.split("\n").map((l) => (l ? `  ${l}` : "")).join("\n")}

Default-credential / dictionary auth probe (authorized; capped attempts; stops on first success or lockout):
${authProbe.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (not run)"}
  Login pages: ${authProbe.loginPages.join(", ") || "(none)"}
  Forms/endpoints: ${authProbe.formsFound}
  Attempts: ${authProbe.attempts}
  Cracked: ${authProbe.cracked.length ? authProbe.cracked.map((c) => `${c.username}/${c.via}`).join("; ") : "none"}
  Missing lockout: ${authProbe.missingLockout}

Built-in injection probes (${probes.attempts} requests incl. ${probes.postAttempts} POST; no files uploaded):
  Reflected XSS: ${probes.xss.length ? "\n" + probes.xss.map((x) => `    - ${x}`).join("\n") : "no reflection of raw payload detected"}
  SQL injection: ${probes.sqli.length ? "\n" + probes.sqli.map((s) => `    - ${s}`).join("\n") : "no database error / boolean / time indicators detected"}
  Upload/extension: ${probes.uploads.length ? "\n" + probes.uploads.map((u) => `    - ${u}`).join("\n") : "no upload-path or filename-reflection indicators beyond HTML review"}

Shellshock (CVE-2014-6271) CGI probe:
${shellshock ? shellshockEvidenceLine(shellshock) : "  (skipped — passive mode)"}

HTTP rate-limit / abuse protection probe (capped GET burst; not the Ops "Rate limit requests" pacing checkbox):
${rateLimitProbe ? rateLimitEvidenceLine(rateLimitProbe) : "  (skipped — passive mode)"}

External tools (Nuclei known-vuln templates + SQLMap):
${toolEvidence.map((l) => `  - ${l}`).join("\n") || "  (not run)"}
  Nuclei/SQLMap deterministic findings in this run: ${toolFindings.length}

API/schema inventory (six metadata paths, no discovered endpoint called):
${apiInventory?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (none found)"}

Firebase / Supabase public metadata (bounded; no writes, no auth-user enumeration):
${baas?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (no public project config found)"}

WordPress REST user enumeration (bounded; two GET requests):
${wpUsers?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (not detected)"}

WordPress plugin/theme vulnerability fingerprint (public version check only; candidate, not exploit proof):
${wpVulns?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (not WordPress or skipped — passive mode)"}

SMTP user enumeration (VRFY only; no mail sent; aggressive mode):
${smtpEnum?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (skipped — passive/standard mode)"}

NemesIIS / CVE-2026-142748 (ASP.NET Framework RCE; single-request nonce proof):
${nemesiis?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (skipped — passive mode)"}

VSL / offer swipe check (video downloadability, copy, protection):
${vsl?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (skipped — passive mode)"}

Harvest probes (CouchDB, GraphQL, db-admin, wallet RPC):
${harvest?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (skipped — passive mode)"}

React2Shell / CVE-2025-55182 (React Server Components RCE probe):
${r2s?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (not a Next.js App Router page or skipped)"}

Next.js surface (middleware bypass differential CVE-2025-29927; image optimizer):
${nextSurface?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (not Next.js or skipped — passive mode)"}

WordPress AI Engine MCP token check (CVE-2025-11749):
${wpMcp?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (no AI Engine MCP namespace detected)"}

Grav CMS admin / Twig SSTI check (CVE-2024-28116):
${grav?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (no Grav admin page detected)"}

Apache Roller installer page-title OGNL check (CVE-2026-134176; benign constant expression):
${roller?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (no Apache Roller installer page detected or skipped — passive mode)"}

Admin panel / console fingerprint (Jenkins, Grafana, RabbitMQ, Tomcat, Solr, YARN, etcd, Consul, MinIO):
${panels?.evidenceLines.map((l) => `  - ${l}`).join("\n") || "  (skipped — passive mode)"}

Safe injection canaries (seed page; ${canaries?.attempts ?? 0} request(s)):
  SSTI: ${canaries?.ssti.length ? "\n" + canaries.ssti.map((l) => `    - ${l}`).join("\n") : "no arithmetic template evaluation detected"}
  XXE: ${canaries?.xxe.length ? "\n" + canaries.xxe.map((l) => `    - ${l}`).join("\n") : "no local entity expansion detected"}
  NoSQL operator heuristic: ${canaries?.nosql.length ? "\n" + canaries.nosql.map((l) => `    - ${l}`).join("\n") : "no $ne/$eq shape shift detected"}
  Prototype reflection: ${canaries?.prototype.length ? "\n" + canaries.prototype.map((l) => `    - ${l}`).join("\n") : "no prototype-style marker reflection detected"}

AI/LLM security probe (prompt injection / insecure output / excessive agency):
${llm ? llm.evidenceLines.map((l) => `  - ${l}`).join("\n") : "  (skipped — passive/standard mode)"}`.slice(0, 95_000);

  let ai: AnalysisResult;
  try {
    ai = await analyze({
      task: "You are PARASIITE AI assessing web security with deep crawl + Nuclei/SQLMap evidence. Cover: SQL injection (including SQLMap and time-based/boolean indicators), reflected/DOM XSS, Nuclei CVE/misconfig hits (treat confirmed Nuclei CRITICAL/HIGH as real unless clearly false-positive), Heartbleed (CVE-2014-0160) and Shellshock (CVE-2014-6271; a confirmed CGI command-exec or time delay is CRITICAL RCE), HTTP rate-limit presence (deterministic HIGH when no 429/Retry-After/RateLimit/WAF throttle observed under a capped burst — DDoS/abuse can inflate cloud bills; INFO when limiting is confirmed; do not confuse with the scanner's own polite pacing), missing/weak security headers, insecure cookies, CSRF on forms, TLS issues, mixed content, information disclosure, cleartext HTTP, file-upload risks, AND authentication weaknesses (successful weak logins = CRITICAL; missing lockout = HIGH). The safe canaries prove only arithmetic template evaluation, local XML entity expansion, an operator-style query shape shift or marker reflection; do not call these command execution or file disclosure. Cite specific URLs from evidence. Do not invent vulns or auth cracks without evidence. Prefer actionable remediation. Note: scanner never uploads files. Contact discovery is not a vulnerability. IMPORTANT: if the evidence reports a bot-protection/challenge wall, say plainly in the summary that the application layer could not be tested and do not report the application as clean.",
      evidence,
    });
  } catch (e) {
    // Don't fail the whole scan when Claude returns broken JSON — keep tool/probe findings.
    const msg = (e as Error).message;
    ai = {
      summary: `Deterministic deep scan finished (crawl, probes, Nuclei/SQLMap). PARASIITE AI triage failed (${msg}). Showing scanner findings only — re-run if you need AI remediation notes.`,
      riskScore: 0,
      findings: [],
    };
  }

  const heartbleedFindings =
    heartbleed?.vulnerable ? [heartbleedFinding(target.hostname, tlsPort, heartbleed)] : [];

  const shellshockFindings = shellshock?.vulnerable ? shellshock.hits.map(shellshockFinding) : [];
  const rateLimitFindings = rateLimitProbe?.findings ?? [];

  const findings = [
    ...(landWall ? [challengeWallFinding(landWall)] : []),
    ...heartbleedFindings,
    ...shellshockFindings,
    ...rateLimitFindings,
    ...toolFindings,
    ...(apiInventory?.findings ?? []),
    ...(baas?.findings ?? []),
    ...(wpUsers?.findings ?? []),
    ...(wpVulns?.findings ?? []),
    ...(smtpEnum?.findings ?? []),
    ...(nemesiis?.findings ?? []),
    ...(vsl?.findings ?? []),
    ...(harvest?.findings ?? []),
    ...(r2s?.findings ?? []),
    ...(nextSurface?.findings ?? []),
    ...(wpMcp?.findings ?? []),
    ...(grav?.findings ?? []),
    ...(roller?.findings ?? []),
    ...(panels?.findings ?? []),
    ...(canaries?.ssti.map((detail) => ({
      title: "Server-side template expression evaluated",
      severity: "MEDIUM" as const,
      category: "Injection",
      description:
        "An arithmetic template canary was evaluated server-side. This proves template evaluation, not command execution or file access. Review the template context and user-controlled data reaching it.",
      evidence: detail,
      remediation:
        "Use logic-less templates where possible, keep user data out of template source, and sandbox template evaluation.",
      references: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-input_validation_testing/18-Testing_for_Server_Side_Template_Injection"],
    })) ?? []),
    ...(canaries?.xxe.map((detail) => ({
      title: "XML parser expanded a local entity",
      severity: "LOW" as const,
      category: "Injection",
      description:
        "A benign local XML entity was expanded in the response. External DTDs, network entities and file URLs were not used, so this is parser behaviour rather than proven file disclosure.",
      evidence: detail,
      remediation: "Disable external entity resolution where not needed and cap XML input size.",
      references: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-input_validation_testing/07-Testing_for_XML_Injection"],
    })) ?? []),
    ...(canaries?.nosql.map((detail) => ({
      title: "Operator-style query pair changed response shape",
      severity: "LOW" as const,
      category: "Injection",
      description:
        "A harmless $ne/$eq sentinel pair produced different response sizes. This is a heuristic for NoSQL/object query parsing; it does not prove data extraction.",
      evidence: detail,
      remediation: "Validate parameter shapes server-side and reject unexpected object/operator syntax.",
      references: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-input_validation_testing/13-Testing_for_NoSQL_Injection"],
    })) ?? []),
    ...(canaries?.prototype.map((detail) => ({
      title: "Prototype-style parameter marker reflected",
      severity: "INFO" as const,
      category: "Injection",
      description:
        "A prototype-style request marker was reflected. This proves parsing/reflection of the marker, not prototype mutation.",
      evidence: detail,
      remediation: "Normalize object keys, reject __proto__/constructor where unintended, and test merge paths with null-prototype objects.",
      references: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-input_validation_testing/15-Testing_for_HTTP_Incoming_Requests"],
    })) ?? []),
    ...authProbe.findings,
    ...(llm?.findings ?? []),
    ...ai.findings,
  ];
  if (hasUsefulContacts(contacts)) {
    findings.unshift(contactFinding(contacts));
  }

  // Collapse boilerplate hygiene findings (rate-limit / headers / cookies /
  // lockout / server banners / CSRF) into one LOW summary so real findings stand out.
  const BOILERPLATE_RE =
    /rate.?limit|lockout|brute.?force|security header|strict-transport-security|\bhsts\b|content-security-policy|\bcsp\b|permissions-policy|cross-origin|\bcoop\b|\bcorp\b|referrer-policy|insecure cookie|httponly|samesite|server (version|banner|technology|header)|web server (banner|version)|technology (version )?disclosure|version disclosure|\bcsrf\b|anti-csrf|x-frame-options|x-content-type-options|clickjacking|certificate (is )?close to expiry|tls certificate/i;
  const isBoilerplate = (f: { title: string; category: string }) => BOILERPLATE_RE.test(`${f.category} ${f.title}`);
  const hygiene = findings.filter(isBoilerplate);
  const core = findings.filter((f) => !isBoilerplate(f));
  if (hygiene.length) {
    const counts: Record<string, number> = {};
    for (const f of hygiene) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
    core.push({
      title: `Security hygiene: ${hygiene.length} boilerplate issue(s) collapsed`,
      severity: "LOW",
      category: "Security Hygiene",
      description:
        `Collapsed ${hygiene.length} hygiene check(s) (${Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(", ")}) covering security headers, rate limiting, cookie flags, login lockout and server banners. ` +
        "These are hardening gaps, not exploitation evidence; the individual items are listed in this evidence field.",
      evidence: hygiene.slice(0, 30).map((f) => `- [${f.severity}] ${f.title}`).join("\n").slice(0, 3500),
      remediation:
        "Apply standard hardening: security headers, rate limiting/account lockout, cookie flags, and hide server version banners.",
      references: [],
    });
  }

  // Deduplicate by title+category
  const seen = new Set<string>();
  const deduped = core.filter((f) => {
    const key = `${f.category}|${f.title}`.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  const riskScore = computeRiskScore(deduped.map((f) => ({ severity: f.severity as Severity })));

  return {
    summary: landWall
      ? `${landWall.vendor} bot protection answered every scan request with an interactive challenge, so the application itself could not be tested. ${ai.summary}`
      : ai.summary,
    riskScore: deduped.length > 0 ? riskScore : ai.riskScore ?? 0,
    findings: deduped.slice(0, 100),
    evidence,
  };
}
