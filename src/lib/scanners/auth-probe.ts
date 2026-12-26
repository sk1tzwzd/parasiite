import Anthropic from "@anthropic-ai/sdk";
import { getClient, CLAUDE_MODEL } from "../claude";
import {
  createNetContext,
  closeNetContext,
  pace,
  withNet,
  type NetContext,
  type NetOptions,
} from "./net-options";
import type { FindingInput } from "../types";

const UA = "PARASIITE-Scanner/1.0 (+authorized security scan)";
const MAX_LOGIN_PATHS = 6;
const MAX_ATTEMPTS = 24;
const ATTEMPT_GAP_MS = 180;
const MAX_BODY = 80_000;

/** Curated dictionary for vibe-coded / default admin credentials. Intentionally short. */
export const DEFAULT_USERNAMES = [
  "admin",
  "administrator",
  "root",
  "user",
  "test",
  "demo",
  "guest",
  "owner",
  "superadmin",
];

export const DEFAULT_PASSWORDS = [
  "admin",
  "admin123",
  "admin1234",
  "Admin123",
  "Admin@123",
  "password",
  "password123",
  "Password1",
  "Password123",
  "passw0rd",
  "123456",
  "12345678",
  "123456789",
  "qwerty",
  "letmein",
  "welcome",
  "welcome1",
  "changeme",
  "default",
  "secret",
  "root",
  "root123",
  "toor",
  "test",
  "test123",
  "demo",
  "demo123",
  "guest",
  "guest123",
  "P@ssw0rd",
  "Pass@123",
  "Login@123",
  "Admin!",
  "admin!",
  "admin@123",
  "administrator",
  "iloveyou",
  "monkey",
  "dragon",
  "master",
  "access",
  "pass",
  "pass123",
  "abc123",
  "abcd1234",
  "111111",
  "000000",
  "123123",
  "1q2w3e4r",
  "qwerty123",
];

/** Extra passwords only used in aggressive mode (common breach-list head). */
export const AGGRESSIVE_PASSWORDS = [
  "Passw0rd", "pass1234", "qwe123", "123qwe", "1qaz2wsx", "asdfgh", "zxcvbn",
  "iloveyou1", "sunshine", "princess", "football", "baseball", "master1",
  "hello123", "freedom", "whatever", "trustno1", "starwars", "computer",
  "jordan23", "harley", "shadow1", "maggie", "cookie1", "flower1",
  "snoopy", "batman1", "superman", "pokemon1", "tigger1", "abc123456",
  "password1!", "P@ssw0rd1", "Admin1234", "admin@2024", "admin@2025", "admin@2026",
  "Welcome1!", "Welcome123", "letmein123", "changeme1", "Changeme123!",
];

const LOGIN_PATHS = [
  "/login",
  "/signin",
  "/sign-in",
  "/auth/login",
  "/auth/signin",
  "/admin",
  "/admin/login",
  "/administrator",
  "/user/login",
  "/account/login",
  "/wp-login.php",
  "/users/sign_in",
  "/session/new",
  "/api/auth/login",
  "/api/login",
];

export type LoginForm = {
  actionUrl: string;
  method: "GET" | "POST";
  userField: string;
  passField: string;
  hidden: Record<string, string>;
  path: string;
};

export type AuthProbeResult = {
  loginPages: string[];
  formsFound: number;
  attempts: number;
  cracked: { username: string; password: string; url: string; via: string }[];
  lockoutSignals: string[];
  missingLockout: boolean;
  evidenceLines: string[];
  findings: FindingInput[];
};

function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

function uniq<T>(items: T[]): T[] {
  return [...new Set(items)];
}

export function extractTitle(html: string): string {
  const m = html.match(/<title[^>]*>([^<]{1,200})<\/title>/i);
  return m?.[1]?.replace(/\s+/g, " ").trim() || "";
}

export function brandTokens(hostname: string, title: string): string[] {
  const hostBase = hostname.replace(/^www\./i, "").split(".")[0] || "";
  const raw = `${hostBase} ${title}`
    .toLowerCase()
    .replace(/[^a-z0-9\s_-]/g, " ")
    .split(/[\s_-]+/)
    .filter((t) => t.length >= 3 && t.length <= 24);
  return uniq([hostBase.toLowerCase(), ...raw].filter(Boolean)).slice(0, 8);
}

/** Expand brand tokens into common vibe-code password patterns. */
export function brandPasswordVariants(tokens: string[]): string[] {
  const out: string[] = [];
  for (const t of tokens) {
    if (!t) continue;
    const cap = t.charAt(0).toUpperCase() + t.slice(1);
    out.push(
      t,
      `${t}123`,
      `${t}1234`,
      `${t}!`,
      `${t}@123`,
      `${cap}123`,
      `${cap}@123`,
      `${cap}!`,
      // Vibe-coded apps love "<project>!20xx" / "<Project>!20xx" shapes.
      `${t}!2024`,
      `${t}!2025`,
      `${t}!2026`,
      `${t}2026`,
      `${t}2026!`,
      `${t}@2026`,
      `${t}#2026`,
      `${cap}!2026`,
      `${cap}2026`,
      `${cap}2026!`,
      `admin${t}`,
      `${t}admin`
    );
  }
  return uniq(out).slice(0, 40);
}

export async function contextualGuesses(opts: {
  hostname: string;
  title: string;
  path: string;
}): Promise<{ username: string; password: string }[]> {
  try {
    const anthropic = getClient();
    const message = await anthropic.messages.create({
      model: CLAUDE_MODEL,
      max_tokens: 800,
      system: `You generate likely default/admin credentials for newly shipped vibe-coded web apps.
Return ONLY JSON: {"pairs":[{"username":"...","password":"..."}]}
Rules:
- Max 12 pairs.
- Respond in English only.
- Focus on weak defaults people actually ship (admin/admin, brand+123, Welcome1, etc.).
- Prefer usernames: admin, administrator, root, user, test, demo.
- Do not include real private passwords or anything unrelated to the brand/host.
- No markdown.`,
      messages: [
        {
          role: "user",
          content: `Hostname: ${opts.hostname}\nPage title: ${opts.title || "(none)"}\nLogin path: ${opts.path}`,
        },
      ],
    });
    const text = message.content
      .filter((b): b is Anthropic.TextBlock => b.type === "text")
      .map((b) => b.text)
      .join("\n");
    const start = text.indexOf("{");
    const end = text.lastIndexOf("}");
    if (start < 0 || end <= start) return [];
    const parsed = JSON.parse(text.slice(start, end + 1)) as {
      pairs?: { username?: string; password?: string }[];
    };
    return (parsed.pairs || [])
      .filter((p) => p.username && p.password)
      .map((p) => ({
        username: String(p.username).slice(0, 64),
        password: String(p.password).slice(0, 64),
      }))
      .slice(0, 12);
  } catch {
    return [];
  }
}

export function parseForms(html: string, pageUrl: URL): LoginForm[] {
  const forms: LoginForm[] = [];
  const formRe = /<form\b[^>]*>[\s\S]*?<\/form>/gi;
  let m: RegExpExecArray | null;
  while ((m = formRe.exec(html))) {
    const block = m[0];
    if (!/<input[^>]*type=["']?password/i.test(block)) continue;

    const actionMatch = block.match(/<form\b[^>]*\baction=["']([^"']*)["']/i);
    const methodMatch = block.match(/<form\b[^>]*\bmethod=["']([^"']*)["']/i);
    const actionRaw = actionMatch?.[1] || pageUrl.pathname || "/";
    let actionUrl: string;
    try {
      actionUrl = new URL(actionRaw, pageUrl).toString();
    } catch {
      continue;
    }

    const inputs = [...block.matchAll(/<input\b[^>]*>/gi)].map((x) => x[0]);
    let userField = "";
    let passField = "";
    const hidden: Record<string, string> = {};

    for (const inp of inputs) {
      const type = (inp.match(/\btype=["']?([^"'>\s]+)/i)?.[1] || "text").toLowerCase();
      const name = inp.match(/\bname=["']([^"']+)["']/i)?.[1];
      const value = inp.match(/\bvalue=["']([^"']*)["']/i)?.[1] ?? "";
      if (!name) continue;
      if (type === "password") passField = name;
      else if (type === "hidden") hidden[name] = value;
      else if (
        type === "text" ||
        type === "email" ||
        type === "tel" ||
        !inp.includes("type=")
      ) {
        if (!userField) userField = name;
        else if (/user|email|login|name|account/i.test(name) && !/user|email|login|name|account/i.test(userField)) {
          userField = name;
        }
      }
    }

    if (!passField) continue;
    if (!userField) userField = "username";

    forms.push({
      actionUrl,
      method: (methodMatch?.[1] || "POST").toUpperCase() === "GET" ? "GET" : "POST",
      userField,
      passField,
      hidden,
      path: pageUrl.pathname,
    });
  }
  return forms;
}

async function fetchPage(
  url: string,
  ctx?: NetContext
): Promise<{ status: number; body: string; headers: Headers; finalUrl: string } | null> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12_000);
  try {
    await pace(ctx);
    const res = await fetch(
      url,
      withNet(ctx, {
        method: "GET",
        redirect: "follow",
        signal: controller.signal,
        headers: { "User-Agent": UA, Accept: "text/html,application/json,*/*" },
      })
    );
    const body = (await res.text().catch(() => "")).slice(0, MAX_BODY);
    return { status: res.status, body, headers: res.headers, finalUrl: res.url || url };
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

type AttemptOutcome = {
  status: number;
  body: string;
  setCookie: string[];
  location: string;
  elapsedMs: number;
  likelySuccess: boolean;
  lockoutHint: boolean;
};

function looksLikeFailure(body: string): boolean {
  return /invalid|incorrect|wrong password|authentication failed|login failed|bad credentials|unauthorized|does not match|try again|system error|server error/i.test(
    body
  );
}

/**
 * Classify a JSON body as a login result envelope. Many APIs answer HTTP 200
 * with `{"status":"error",...}` while still setting an anonymous session
 * cookie — a cookie alone must not be read as a successful login.
 */
function jsonEnvelopeOutcome(body: string): "success" | "failure" | null {
  const t = body.trim();
  if (!t.startsWith("{")) return null;
  try {
    const j = JSON.parse(t) as unknown;
    if (!j || typeof j !== "object" || Array.isArray(j)) return null;
    const o = j as Record<string, unknown>;
    if (o.success === false || o.ok === false || o.authenticated === false) return "failure";
    if (typeof o.status === "string" && /^(error|fail|failed)$/i.test(o.status)) return "failure";
    if (typeof o.error === "string" && o.error.trim().length > 0) return "failure";
    if (o.success === true || o.ok === true || o.authenticated === true) return "success";
    if (typeof o.status === "string" && /^(ok|success|authenticated)$/i.test(o.status)) return "success";
    for (const k of ["token", "access_token", "accessToken", "id_token", "jwt", "userId", "user", "data"]) {
      const v = o[k];
      if (v !== undefined && v !== null && v !== false && v !== "") return "success";
    }
    return null;
  } catch {
    return null;
  }
}

function cookieNames(setCookie: string[]): string[] {
  return setCookie
    .map((c) => c.split("=")[0]!.trim().toLowerCase())
    .filter(Boolean);
}

/** A signal that is hard to explain as an ordinary failed attempt. */
function isStrongAuthSignal(o: AttemptOutcome): boolean {
  if (o.status === 401 || o.status === 403) return false;
  const envelope = jsonEnvelopeOutcome(o.body);
  if (envelope === "failure") return false;
  if (envelope === "success") return true;
  if (
    o.status >= 300 &&
    o.status < 400 &&
    o.location &&
    !/login|signin|sign-in|auth/i.test(o.location) &&
    /dashboard|admin|account|panel|portal|welcome|workspace|overview|\/app\b|\/home\b|\/feed\b|\/me\b/i.test(o.location)
  ) {
    return true;
  }
  if (
    o.status >= 200 &&
    o.status < 400 &&
    /dashboard|sign\s*out|log\s*out|welcome back|admin panel|control panel|my account/i.test(o.body) &&
    !looksLikeFailure(o.body)
  ) {
    return true;
  }
  return false;
}

function looksLikeSuccess(body: string, status: number, setCookie: string[], baselineFailHints: boolean): boolean {
  if (status === 401 || status === 403) return false;
  if (looksLikeFailure(body) && !baselineFailHints) return false;
  const envelope = jsonEnvelopeOutcome(body);
  if (envelope === "failure") return false;
  if (envelope === "success") return true;
  // Session cookie often appears on success
  const sessionCookie = setCookie.some((c) =>
    /session|sid|auth|token|jwt|connect\.sid|wordpress_logged_in/i.test(c)
  );
  if (sessionCookie && status >= 200 && status < 400 && !looksLikeFailure(body)) return true;
  if (
    status >= 200 &&
    status < 400 &&
    /dashboard|sign\s*out|log\s*out|welcome back|admin panel|control panel|my account/i.test(body) &&
    !looksLikeFailure(body)
  ) {
    return true;
  }
  // API-style JSON success
  if (/["'](?:ok|success|authenticated)["']\s*:\s*true/i.test(body) && !looksLikeFailure(body)) return true;
  return false;
}

function looksLikeLockout(status: number, body: string): boolean {
  if (status === 429) return true;
  return /too many|rate limit|locked|lockout|try again later|temporarily blocked|account.*(locked|disabled)|cool.?down/i.test(
    body
  );
}

async function submitCreds(
  form: LoginForm,
  username: string,
  password: string,
  ctx?: NetContext
): Promise<AttemptOutcome> {
  const started = Date.now();
  const params = new URLSearchParams({ ...form.hidden, [form.userField]: username, [form.passField]: password });

  // Also try common JSON API shape when action looks like /api/
  const isApi = /\/api\//i.test(form.actionUrl) || form.actionUrl.endsWith("/login");

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12_000);
  try {
    await pace(ctx);
    let res: Response;
    if (form.method === "GET") {
      const u = new URL(form.actionUrl);
      params.forEach((v, k) => u.searchParams.set(k, v));
      res = await fetch(u.toString(), withNet(ctx, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: { "User-Agent": UA },
      }));
    } else if (isApi) {
      // Try form-encoded first; many Next/Express apps accept it
      res = await fetch(form.actionUrl, withNet(ctx, {
        method: "POST",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": UA,
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json, text/html, */*",
        },
        body: params.toString(),
      }));
      // If clearly rejected as wrong content type, retry JSON
      if (res.status === 415 || res.status === 400) {
        res = await fetch(form.actionUrl, withNet(ctx, {
          method: "POST",
          redirect: "manual",
          signal: controller.signal,
          headers: {
            "User-Agent": UA,
            "Content-Type": "application/json",
            Accept: "application/json, text/html, */*",
          },
          body: JSON.stringify({
            ...form.hidden,
            [form.userField]: username,
            [form.passField]: password,
            email: username,
            username,
            password,
          }),
        }));
      }
    } else {
      res = await fetch(form.actionUrl, withNet(ctx, {
        method: "POST",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": UA,
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "text/html,application/json,*/*",
        },
        body: params.toString(),
      }));
    }

    const body = (await res.text().catch(() => "")).slice(0, MAX_BODY);
    const setCookie = res.headers.getSetCookie?.() ?? [];
    const elapsedMs = Date.now() - started;
    const lockoutHint = looksLikeLockout(res.status, body);
    const sessionCookie = setCookie.some((c) => /session|sid|auth|token|jwt|connect\.sid|wordpress_logged_in|logged_in/i.test(c));
    // Redirect away from login often means success — but ONLY when it lands on
    // a clearly post-auth destination or a session cookie was minted. Bare
    // redirects to homepages, canonical hosts or docs are the classic false
    // positive (verified: ethplorer 301 -> GitHub wiki, robosats 302 -> .org,
    // coursera/zhihu 301 -> www host, all without any session cookie).
    const location = res.headers.get("location") || "";
    const postAuthLocation = /dashboard|admin|account|panel|portal|welcome|workspace|overview|\/app\b|\/home\b|\/feed\b|\/me\b/i.test(location);
    const redirectSuccess =
      res.status >= 300 &&
      res.status < 400 &&
      Boolean(location) &&
      !/login|signin|sign-in|auth/i.test(location) &&
      (sessionCookie || postAuthLocation);

    const likelySuccess =
      (redirectSuccess || looksLikeSuccess(body, res.status, setCookie, looksLikeFailure(body))) && !lockoutHint;

    return {
      status: res.status,
      body,
      setCookie,
      location,
      elapsedMs,
      likelySuccess: likelySuccess && !lockoutHint,
      lockoutHint,
    };
  } catch {
    return {
      status: 0,
      body: "",
      setCookie: [],
      location: "",
      elapsedMs: Date.now() - started,
      likelySuccess: false,
      lockoutHint: false,
    };
  } finally {
    clearTimeout(timeout);
  }
}

function syntheticApiForm(origin: URL): LoginForm {
  return {
    actionUrl: new URL("/api/auth/login", origin).toString(),
    method: "POST",
    userField: "email",
    passField: "password",
    hidden: {},
    path: "/api/auth/login",
  };
}

function syntheticJsonLoginForm(origin: URL, path: string): LoginForm {
  return {
    actionUrl: new URL(path, origin).toString(),
    method: "POST",
    userField: "username",
    passField: "password",
    hidden: {},
    path,
  };
}

export async function probeDefaultAuth(opts: {
  origin: URL;
  landingHtml: string;
  activeTests: boolean;
  net?: NetOptions;
  aggressive?: boolean;
}): Promise<AuthProbeResult> {
  const empty: AuthProbeResult = {
    loginPages: [],
    formsFound: 0,
    attempts: 0,
    cracked: [],
    lockoutSignals: [],
    missingLockout: false,
    evidenceLines: [],
    findings: [],
  };

  if (!opts.activeTests) {
    empty.evidenceLines.push("Auth dictionary probe skipped (active tests disabled).");
    return empty;
  }

  const ctx = createNetContext(opts.net);
  try {
    return await runAuthProbe(opts, ctx, empty);
  } finally {
    await closeNetContext(ctx);
  }
}

async function runAuthProbe(
  opts: { origin: URL; landingHtml: string; activeTests: boolean; net?: NetOptions; aggressive?: boolean },
  ctx: NetContext,
  empty: AuthProbeResult
): Promise<AuthProbeResult> {
  const attemptsCap = opts.aggressive ? 60 : MAX_ATTEMPTS;
  const gapMs = opts.aggressive ? 120 : ATTEMPT_GAP_MS;

  const hostname = opts.origin.hostname;
  const title = extractTitle(opts.landingHtml);
  const tokens = brandTokens(hostname, title);
  const brandPasses = brandPasswordVariants(tokens);

  const pagesToCheck = uniq([
    opts.origin.toString(),
    ...LOGIN_PATHS.map((p) => new URL(p, opts.origin).toString()),
  ]).slice(0, MAX_LOGIN_PATHS + 1);

  const forms: LoginForm[] = [];
  const loginPages: string[] = [];

  // Landing page forms
  for (const f of parseForms(opts.landingHtml, opts.origin)) {
    forms.push(f);
    loginPages.push(opts.origin.pathname || "/");
  }

  for (const pageUrl of pagesToCheck.slice(1)) {
    const page = await fetchPage(pageUrl, ctx);
    if (!page || page.status >= 400) continue;
    const pageOrigin = new URL(page.finalUrl);
    const found = parseForms(page.body, pageOrigin);
    if (found.length || /type=["']?password/i.test(page.body) || /sign\s*in|log\s*in|password/i.test(page.body)) {
      loginPages.push(pageOrigin.pathname);
    }
    forms.push(...found);
    // If page looks like a login SPA with no classic form, add synthetic API targets
    if (found.length === 0 && /sign\s*in|log\s*in|password/i.test(page.body)) {
      forms.push(syntheticApiForm(opts.origin));
      forms.push(syntheticJsonLoginForm(opts.origin, pageOrigin.pathname));
    }
  }

  // Always consider common JSON login endpoints for modern apps
  forms.push(syntheticApiForm(opts.origin));
  forms.push(syntheticJsonLoginForm(opts.origin, "/api/login"));
  forms.push(syntheticJsonLoginForm(opts.origin, "/login"));

  // Dedupe by actionUrl+fields
  const seenForm = new Set<string>();
  const uniqueForms = forms.filter((f) => {
    const key = `${f.method}:${f.actionUrl}:${f.userField}:${f.passField}`;
    if (seenForm.has(key)) return false;
    seenForm.add(key);
    return true;
  }).slice(0, 4);

  if (uniqueForms.length === 0) {
    empty.evidenceLines.push("No login forms or common auth endpoints detected for dictionary probe.");
    return empty;
  }

  const primary = uniqueForms[0]!;
  const aiPairs = await contextualGuesses({
    hostname,
    title,
    path: primary.path,
  });

  type Cred = { username: string; password: string; via: string };
  const queue: Cred[] = [];

  for (const p of aiPairs) {
    queue.push({ ...p, via: "claude-contextual" });
  }
  for (const u of ["admin", "administrator", tokens[0] || "admin"].filter(Boolean)) {
    for (const pass of [...(opts.aggressive ? AGGRESSIVE_PASSWORDS : []), ...brandPasses.slice(0, 12), ...DEFAULT_PASSWORDS.slice(0, opts.aggressive ? DEFAULT_PASSWORDS.length : 20)]) {
      queue.push({ username: u, password: pass, via: brandPasses.includes(pass) ? "brand-wordlist" : "default-wordlist" });
    }
  }

  // Prefer AI + brand first, then defaults; dedupe
  const seenCred = new Set<string>();
  const creds = queue.filter((c) => {
    const key = `${c.username.toLowerCase()}:${c.password}`;
    if (seenCred.has(key)) return false;
    seenCred.add(key);
    return true;
  }).slice(0, attemptsCap);

  const evidenceLines: string[] = [
    `Auth probe: ${uniqueForms.length} login target(s), ${creds.length} credential attempts (cap ${attemptsCap}).`,
    `Brand tokens: ${tokens.join(", ") || "(none)"}`,
    `Claude contextual pairs: ${aiPairs.length}`,
  ];

  const cracked: AuthProbeResult["cracked"] = [];
  const lockoutSignals: string[] = [];
  let attempts = 0;
  const timings: number[] = [];
  let consecutiveFails = 0;

  outer: for (const form of uniqueForms) {
    // Baseline with a bogus credential: shows what an ordinary failed login
    // looks like (status, redirect, cookie names, JSON error envelope). A real
    // crack must differ from it — a generic session cookie or a 200 does not.
    const baseline = await submitCreds(
      form,
      `no-such-user-${Date.now().toString(36)}`,
      `wrong-${Math.random().toString(36).slice(2)}`,
      ctx
    );
    const baselineCookies = cookieNames(baseline.setCookie);

    for (const cred of creds) {
      if (attempts >= attemptsCap) break outer;
      if (cracked.length > 0) break outer; // stop after first crack

      const outcome = await submitCreds(form, cred.username, cred.password, ctx);
      attempts++;
      timings.push(outcome.elapsedMs);

      if (outcome.lockoutHint) {
        lockoutSignals.push(
          `Attempt #${attempts} → HTTP ${outcome.status} lockout/rate-limit signal (${cred.via})`
        );
        evidenceLines.push(lockoutSignals[lockoutSignals.length - 1]!);
        break outer;
      }

      if (outcome.likelySuccess) {
        const stronger =
          !baseline.likelySuccess ||
          isStrongAuthSignal(outcome) ||
          outcome.status !== baseline.status ||
          outcome.location !== baseline.location ||
          cookieNames(outcome.setCookie).some((n) => !baselineCookies.includes(n));
        if (stronger) {
          cracked.push({
            username: cred.username,
            password: cred.password,
            url: form.actionUrl,
            via: cred.via,
          });
          evidenceLines.push(
            `CRACKED via ${cred.via}: username="${cred.username}" password="${cred.password}" against ${form.actionUrl} (HTTP ${outcome.status})`
          );
          break outer;
        }
      }

      consecutiveFails++;
      await sleep(gapMs);
    }
  }

  // Missing lockout: several failures, no 429/lockout text, no clear progressive delay
  const missingLockout =
    consecutiveFails >= 8 &&
    lockoutSignals.length === 0 &&
    cracked.length === 0;

  if (missingLockout) {
    evidenceLines.push(
      `No lockout/rate-limit detected after ${consecutiveFails} failed login attempts (~${ATTEMPT_GAP_MS}ms apart). Site may be vulnerable to online dictionary / brute-force attacks.`
    );
  } else if (lockoutSignals.length) {
    evidenceLines.push("Target showed lockout or rate-limiting during probe (good).");
  }

  const findings: FindingInput[] = [];

  for (const c of cracked) {
    findings.push({
      title: "Default or weak admin credential accepted",
      severity: "CRITICAL",
      category: "Authentication",
      description: `An authorized dictionary/contextual credential probe successfully authenticated to the login endpoint. Username "${c.username}" worked with a weak/default password derived from ${c.via}. Vibe-coded projects frequently ship with predictable admin passwords.`,
      evidence: `URL: ${c.url}\nUsername: ${c.username}\nPassword: ${c.password}\nSource: ${c.via}`,
      remediation:
        "Immediately rotate the compromised password to a long random secret (password manager). Disable or rename default admin accounts. Enforce MFA. Add account lockout / progressive delays / CAPTCHA after failed attempts. Never ship default credentials.",
      references: [
        "https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks",
        "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
      ],
    });
  }

  if (missingLockout) {
    findings.push({
      title: "Login endpoint lacks brute-force / dictionary lockout",
      severity: "HIGH",
      category: "Authentication",
      description: `Sent ${consecutiveFails} failed login attempts in rapid succession against a detected login surface without receiving HTTP 429, account-lock messages, or other cool-down signals. Attackers can run online dictionary attacks against common vibe-code admin passwords.`,
      evidence: evidenceLines.join("\n"),
      remediation:
        "Implement per-account and per-IP rate limiting, temporary lockout after repeated failures, progressive delays, and optionally CAPTCHA/MFA. Log and alert on credential stuffing patterns. Prefer secure password reset over unlimited guess attempts.",
      references: [
        "https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks",
        "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
      ],
    });
  } else if (uniqueForms.length > 0 && attempts > 0 && lockoutSignals.length === 0 && cracked.length === 0) {
    findings.push({
      title: "Login surface found — default credentials not accepted",
      severity: "INFO",
      category: "Authentication",
      description: `A login form or auth API was probed with ${attempts} common/default and brand-derived credentials. None succeeded in this pass. Continue monitoring; ensure lockout controls are present.`,
      evidence: evidenceLines.join("\n"),
      remediation: "Keep MFA and lockout enabled. Rotate any shared or documented demo credentials.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"],
    });
  }

  return {
    loginPages: uniq(loginPages),
    formsFound: uniqueForms.length,
    attempts,
    cracked,
    lockoutSignals,
    missingLockout,
    evidenceLines,
    findings,
  };
}
