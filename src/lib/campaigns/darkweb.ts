/**
 * Dark-web credential sweep.
 *
 * Discovery uses Ahmia's clearnet index of Tor hidden services. Result pages
 * are fetched through an optional local Tor HTTP proxy (TOR_HTTP_PROXY). Without
 * a proxy the sweep still returns Ahmia titles/snippets but reads no onion page.
 *
 * Only public .onion pages are read. Raw values are sealed in the existing
 * vault; only masked values leave the server. No onion content is sent to the
 * analysis model.
 */
import { ProxyAgent, fetch as undiciFetch, type Dispatcher } from "undici";
import { prisma } from "../db";
import { detectSecrets, validateSecret, type DetectedSecret } from "../scanners/secrets";
import { assertActiveAdmin } from "./access-control";
import { accessFingerprint, sealSecret } from "./vault";
import { recordCredential, recordDetectedSecret } from "../loot/credentials";

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
// Ahmia's clearnet search throttles hard after one query; its onion service
// answered every query reliably through Tor (20-30 s each).
const AHMIA_ONION = "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion";
const AHMIA_CLEAR = "https://ahmia.fi";
const AHMIA_TIMEOUT_MS = 40_000;
const ONION_TIMEOUT_MS = 30_000;
const MAX_PAGE_BYTES = 1_000_000;
const MAX_HITS = 20;
const MAX_PAGES = 4;
const MAX_SECRETS = 25;
const MAX_VALIDATIONS = 3;
const MAX_COMBOS = 20;
const MAX_SNIPPET = 400;

const ONION_HOST = /^[a-z2-7]{16,56}\.onion$/i;
const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i;
const EMAIL_ATOM = "[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}";
const COMBO_LINE = new RegExp(`^(${EMAIL_ATOM})\\s*[:;|,\\t]\\s*(\\S{6,80})$`, "i");
const LABELED_COMBO = new RegExp(
  `^(?:login|user(?:name)?|email)\\s*[:=]\\s*(${EMAIL_ATOM})\\s+(?:pass(?:word)?|pwd)\\s*[:=]\\s*(\\S{6,80})$`,
  "i",
);

export type DarkwebHit = {
  onionUrl: string;
  title: string;
  snippet: string;
  lastSeen: string | null;
  fetched: boolean;
  bytes: number;
  secrets: number;
  combos: number;
};

type Combo = { login: string; password: string };

function stripTags(html: string): string {
  return html
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&mdash;/g, "\u2014")
    .replace(/&ndash;/g, "\u2013")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&nbsp;/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

let torAgent: ProxyAgent | null = null;

function torDispatcher(): Dispatcher | null {
  const proxy = process.env.TOR_HTTP_PROXY?.trim();
  if (!proxy) return null;
  try {
    if (!torAgent) torAgent = new ProxyAgent(proxy);
    return torAgent;
  } catch {
    return null;
  }
}

async function fetchText(
  url: string,
  timeoutMs: number,
  useTor: boolean,
  extraHeaders: Record<string, string> = {},
): Promise<string | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    // The npm ProxyAgent is not interface-compatible with Node's built-in
    // fetch; use undici's own fetch so one dispatcher implementation is used.
    const init: NonNullable<Parameters<typeof undiciFetch>[1]> = {
      signal: controller.signal,
      redirect: "follow",
      headers: { "User-Agent": UA, Accept: "text/html,text/plain;q=0.9,*/*;q=0.5", ...extraHeaders },
    };
    if (useTor) {
      const dispatcher = torDispatcher();
      if (!dispatcher) return null;
      init.dispatcher = dispatcher;
    }
    const response = await undiciFetch(url, init);
    if (!response.ok) return null;
    return Buffer.from(await response.arrayBuffer()).subarray(0, MAX_PAGE_BYTES).toString("utf8");
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

type AhmiaHit = { onionUrl: string; title: string; snippet: string; lastSeen: string | null };

async function ahmiaSearchOnce(base: string, useTor: boolean, query: string): Promise<AhmiaHit[] | null> {
  const homeUrl = `${base}/`;
  const home = await fetchText(homeUrl, AHMIA_TIMEOUT_MS, useTor);
  if (!home) return null;
  const token = home.match(/name="([0-9a-f]{6,10})"\s+value="([0-9a-f]{6,10})"/i);
  if (!token) return null;
  const searchUrl = `${base}/search/?q=${encodeURIComponent(query)}&${token[1]}=${token[2]}`;
  const html = await fetchText(searchUrl, AHMIA_TIMEOUT_MS, useTor, {
    Referer: homeUrl,
    "Accept-Language": "en-US,en;q=0.9",
  });
  if (!html) return null;

  const hits: AhmiaHit[] = [];
  const seen = new Set<string>();
  for (const match of html.matchAll(/<li class="result">([\s\S]*?)<\/li>/g)) {
    const block = match[1] ?? "";
    const redirected = block.match(/redirect_url=([^&"]+)/);
    if (!redirected?.[1]) continue;
    let onionUrl = "";
    try {
      onionUrl = decodeURIComponent(redirected[1]);
    } catch {
      continue;
    }
    let host = "";
    try {
      host = new URL(onionUrl).hostname.toLowerCase();
    } catch {
      continue;
    }
    if (!ONION_HOST.test(host)) continue;
    if (seen.has(onionUrl)) continue;
    seen.add(onionUrl);
    hits.push({
      onionUrl,
      title: stripTags(block.match(/<h4>([\s\S]*?)<\/h4>/)?.[1] ?? "").slice(0, 200),
      snippet: stripTags(block.match(/<p>([\s\S]*?)<\/p>/)?.[1] ?? "").slice(0, MAX_SNIPPET),
      lastSeen: block.match(/data-timestamp="([^"]+)"/)?.[1]?.slice(0, 60) ?? null,
    });
    if (hits.length >= MAX_HITS) break;
  }
  return hits;
}

/**
 * Ahmia needs the hidden token from its homepage. The index itself is a partial
 * view of the Tor network: absence of a result is not evidence of absence.
 * Prefer the onion service through Tor (the clearnet search throttles after one
 * query); fall back to clearnet when Tor is unavailable. `null` means the index
 * could not be reached at all, which is different from an empty result set.
 */
async function ahmiaSearch(query: string): Promise<AhmiaHit[] | null> {
  const tor = Boolean(process.env.TOR_HTTP_PROXY?.trim());
  const attempts: Array<{ base: string; useTor: boolean }> = tor
    ? [{ base: AHMIA_ONION, useTor: true }, { base: AHMIA_CLEAR, useTor: false }]
    : [{ base: AHMIA_CLEAR, useTor: false }];
  for (const attempt of attempts) {
    const hits = await ahmiaSearchOnce(attempt.base, attempt.useTor, query);
    if (hits !== null) return hits;
  }
  return null;
}

/** Strip markup but keep line boundaries, so combo lines stay separate. */
function htmlToText(html: string): string {
  return html
    .replace(/<script\b[\s\S]*?<\/script>/gi, "\n")
    .replace(/<style\b[\s\S]*?<\/style>/gi, "\n")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(?:p|div|li|tr|h[1-6]|pre|section|article|td|th)>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&nbsp;/gi, " ")
    .replace(/[ \t]+/g, " ");
}

/**
 * Extract `login:password` pairs from free-form page text. Only lines that are
 * exactly `email<sep>password` (or a labeled `Login: email Password: pass` form)
 * count; plain contact emails and HTML spill must not become credentials.
 */
export function extractCombos(text: string): Combo[] {
  const out: Combo[] = [];
  const seen = new Set<string>();
  const lines = text.split(/\r?\n/).slice(0, 20_000);
  for (const raw of lines) {
    const line = raw.trim();
    if (line.length < 10 || line.length > 200) continue;
    const match = line.match(COMBO_LINE) ?? line.match(LABELED_COMBO);
    if (!match) continue;
    const login = match[1]!.trim();
    const password = match[2]!.trim();
    if (!EMAIL.test(login)) continue;
    if (password.length < 6 || password.length > 80) continue;
    if (/\s/.test(password)) continue;
    if (password.toLowerCase() === login.toLowerCase()) continue;
    // Reject leftover markup and prose noise; passwords may legitimately contain @.
    if (/[<>]/.test(password)) continue;
    if (/^[.\-_/\\]+$/.test(password)) continue;
    const key = `${login.toLowerCase()}\0${password}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ login, password });
    if (out.length >= MAX_COMBOS) break;
  }
  return out;
}

function maskPassword(password: string): string {
  return password.length <= 3 ? "*".repeat(password.length) : `${password.slice(0, 1)}${"*".repeat(Math.min(password.length - 1, 8))}`;
}

async function storeDetected(
  userId: string,
  sourceUrl: string,
  detected: DetectedSecret,
  validationStatus: string,
  validationDetail: string | null,
): Promise<string | null> {
  const fingerprint = accessFingerprint(detected.detectorId, "", detected.secret);
  const exists = await prisma.harvestedSecret.findUnique({
    where: { userId_detectorId_fingerprint: { userId, detectorId: detected.detectorId, fingerprint } },
    select: { id: true },
  });
  if (exists) return null;
  const row = await prisma.harvestedSecret.create({
    data: {
      userId,
      scanId: null,
      sourceUrl,
      detectorId: detected.detectorId,
      provider: detected.provider,
      label: detected.label,
      type: detected.type,
      masked: detected.masked,
      fingerprint,
      ciphertext: sealSecret(detected.secret),
      validationStatus,
      validationDetail,
    },
    select: { id: true },
  });
  await recordDetectedSecret({ userId, sourceKind: "DARKWEB", sourceUrl, sourceId: row.id, detected }).catch(() => false);
  return row.id;
}

async function storeCombo(userId: string, sourceUrl: string, combo: Combo): Promise<string | null> {
  const secret = `${combo.login}\n${combo.password}`;
  const fingerprint = accessFingerprint("darkweb_combo", "", secret);
  const exists = await prisma.harvestedSecret.findUnique({
    where: { userId_detectorId_fingerprint: { userId, detectorId: "darkweb_combo", fingerprint } },
    select: { id: true },
  });
  if (exists) return null;
  const row = await prisma.harvestedSecret.create({
    data: {
      userId,
      scanId: null,
      sourceUrl,
      detectorId: "darkweb_combo",
      provider: "Dark web",
      label: "Leaked login / password pair",
      type: "credential",
      masked: `${combo.login}:${maskPassword(combo.password)}`,
      fingerprint,
      ciphertext: sealSecret(secret),
      validationStatus: "UNVALIDATED",
      validationDetail: "Login and password are stored as two newline-separated fields.",
    },
    select: { id: true },
  });
  await recordCredential({
    userId,
    kind: "LOGIN",
    login: combo.login,
    label: "Leaked login / password pair",
    provider: "Dark web",
    secret: combo.password,
    masked: `${combo.login}:${maskPassword(combo.password)}`,
    sourceUrl,
    sourceKind: "DARKWEB",
    sourceId: row.id,
    detectorId: "darkweb_combo",
  }).catch(() => false);
  return row.id;
}

export async function sweepDarkWeb(
  userId: string,
  input: { query: string; pages?: number },
): Promise<Record<string, unknown>> {
  await assertActiveAdmin(userId);
  const query = input.query.trim().slice(0, 100);
  if (query.length < 2) throw new Error("Enter at least two characters (domain, brand or email).");
  const pageBudget = Math.max(0, Math.min(input.pages ?? 2, MAX_PAGES));
  const torEnabled = Boolean(process.env.TOR_HTTP_PROXY?.trim());

  const results = await ahmiaSearch(query);
  if (results === null) {
    return {
      query,
      torEnabled,
      hits: [],
      pagesFetched: 0,
      inserted: 0,
      combinations: 0,
      secrets: [],
      note: "Ahmia's index could not be reached (both the onion service and clearnet failed). The index is often slow; try again.",
    };
  }
  const hits: DarkwebHit[] = results.slice(0, MAX_HITS).map((hit) => ({
    ...hit,
    fetched: false,
    bytes: 0,
    secrets: 0,
    combos: 0,
  }));
  if (!hits.length) {
    return {
      query,
      torEnabled,
      hits: [],
      pagesFetched: 0,
      inserted: 0,
      combinations: 0,
      secrets: [],
      note: "Ahmia returned no onion results for this query. The index is partial; try a shorter brand term or a domain.",
    };
  }

  let inserted = 0;
  let combinations = 0;
  let pagesFetched = 0;
  let validations = 0;
  const returned: Array<Record<string, unknown>> = [];

  for (const hit of hits) {
    if (pagesFetched >= pageBudget) break;
    if (!torEnabled) break;
    const text = await fetchText(hit.onionUrl, ONION_TIMEOUT_MS, true);
    if (!text) continue;
    pagesFetched++;
    hit.fetched = true;
    hit.bytes = text.length;

    const combos = extractCombos(htmlToText(text));
    for (const combo of combos.slice(0, MAX_COMBOS)) {
      if (await storeCombo(userId, hit.onionUrl, combo)) {
        combinations++;
        inserted++;
      }
      hit.combos++;
      if (inserted >= MAX_SECRETS) break;
    }

    for (const detected of detectSecrets(text)) {
      if (inserted >= MAX_SECRETS) break;
      let validationStatus = "UNVALIDATED";
      let validationDetail: string | null = null;
      if (validations < MAX_VALIDATIONS && detected.secret) {
        validations++;
        try {
          const validation = await validateSecret(detected);
          validationStatus = validation.status.toUpperCase();
          validationDetail = validation.detail.slice(0, 500);
        } catch {
          /* provider unreachable; keep unvalidated */
        }
      }
      if (await storeDetected(userId, hit.onionUrl, detected, validationStatus, validationDetail)) {
        inserted++;
        hit.secrets++;
        returned.push({
          provider: detected.provider,
          label: detected.label,
          type: detected.type,
          masked: detected.masked,
          sourceUrl: hit.onionUrl,
        });
      }
    }
    if (inserted >= MAX_SECRETS) break;
  }

  return {
    query,
    torEnabled,
    hits,
    pagesFetched,
    inserted,
    combinations,
    secrets: returned,
    note: torEnabled
      ? "Ahmia is a partial onion index; only public pages were read, and no page content was sent to the analysis model. Tor fetches are slow by nature."
      : "Tor is not configured (TOR_HTTP_PROXY), so only Ahmia titles/snippets were returned. Set TOR_HTTP_PROXY to read onion pages.",
  };
}
