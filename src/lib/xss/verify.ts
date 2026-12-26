/**
 * Bounded reflected-XSS execution verifier.
 *
 * Connects to a local Chromium worker over CDP, loads the target page once per
 * payload with request interception (same-origin only), and proves execution by
 * observing a nonce that only inline JavaScript can set. It never reads or
 * exfiltrates cookies or storage by default, and a reflection without execution
 * is never upgraded to a successful exploit.
 */
import { randomBytes } from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { prisma } from "../db";
import { assertPublicUrl } from "../scanners/ssrf";

const NAV_TIMEOUT_MS = 12_000;
const MAX_ATTEMPTS = 2;

export type XssAttempt = {
  nonce: string;
  payload: string;
  executed: boolean;
  reflectedRaw: boolean;
  error?: string;
};

export type XssVerifyResult = {
  url: string;
  param: string;
  csp: string | null;
  attempts: XssAttempt[];
  executed: boolean;
  findingId: string | null;
  note: string;
};

/** True when a page request may proceed: same-origin, or a benign scheme. */
export function sameOriginAllowed(requestUrl: string, origin: string): boolean {
  try {
    const url = new URL(requestUrl);
    if (url.origin === origin) return true;
    return url.protocol === "data:" || url.protocol === "about:" || url.protocol === "blob:";
  } catch {
    return false;
  }
}

/** Two distinct inline/non-inline payloads, each with its own fresh nonce. */
export function buildAttemptPayloads(): Array<{ nonce: string; payload: string }> {
  const inline = `vs${randomBytes(6).toString("hex")}`;
  const event = `vs${randomBytes(6).toString("hex")}`;
  return [
    { nonce: inline, payload: `<script>window.__vsxss=${JSON.stringify(inline)}</script>` },
    { nonce: event, payload: `<img src=x onerror="window.__vsxss='${event}'">` },
  ];
}

/** Chromium's DevTools endpoint rejects non-IP Host headers; resolve first. */
async function resolvableBrowserUrl(browserUrl: string): Promise<string> {
  try {
    const url = new URL(browserUrl);
    if (url.protocol !== "http:" && url.protocol !== "https:") return browserUrl;
    if (net.isIP(url.hostname)) return browserUrl;
    const resolved = await dns.lookup(url.hostname);
    if (resolved?.address) {
      url.hostname = resolved.address;
      return url.toString().replace(/\/$/, "");
    }
  } catch {
    /* fall back to the configured URL */
  }
  return browserUrl;
}

export async function verifyStoredXss(input: {
  submitUrl: string;
  viewUrl: string;
  param: string;
  userId: string;
  scanId?: string | null;
}): Promise<{ stored: boolean; executed: boolean; nonce: string; findingId: string | null; note: string }> {
  const submit = new URL(input.submitUrl);
  const view = new URL(input.viewUrl);
  if (!["http:", "https:"].includes(submit.protocol) || !["http:", "https:"].includes(view.protocol)) {
    throw new Error("Only HTTP/HTTPS URLs are supported.");
  }
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(input.param)) throw new Error("Provide one alphanumeric parameter name.");
  await assertPublicUrl(submit.toString());
  await assertPublicUrl(view.toString());
  const browserUrl = process.env.BROWSER_CDP_URL?.trim();
  if (!browserUrl) return { stored: false, executed: false, nonce: "", findingId: null, note: "Browser worker is not configured (BROWSER_CDP_URL)." };

  const nonce = `vs${randomBytes(6).toString("hex")}`;
  const payload = `<script>window.__vsxss='${nonce}'</script>`;

  // Submit once over HTTP; redirects are revalidated on every hop.
  let current = submit;
  let stored = false;
  for (let hop = 0; hop <= 3; hop++) {
    const safe = await assertPublicUrl(current.toString());
    const response = await fetch(safe, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "PARASIITE-XSS/1" },
      body: new URLSearchParams({ [input.param]: payload }).toString(),
      signal: AbortSignal.timeout(12_000),
    });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) break;
      current = new URL(location, safe);
      continue;
    }
    stored = response.ok;
    break;
  }
  if (!stored) return { stored: false, executed: false, nonce, findingId: null, note: "The submit URL did not accept the stored payload." };

  const puppeteer = await import("puppeteer-core");
  const browser = await puppeteer.connect({ browserURL: await resolvableBrowserUrl(browserUrl), defaultViewport: { width: 1280, height: 800 } });
  let executed = false;
  let csp: string | null = null;
  try {
    const page = await browser.newPage();
    try {
      await page.setRequestInterception(true);
      page.on("request", (request) => {
        try {
          if (sameOriginAllowed(request.url(), view.origin)) void request.continue();
          else void request.abort();
        } catch {
          /* handled */
        }
      });
      page.on("dialog", (dialog) => void dialog.dismiss().catch(() => null));
      const response = await page.goto(view.toString(), { waitUntil: "domcontentloaded", timeout: NAV_TIMEOUT_MS });
      const policy = response?.headers()["content-security-policy"];
      if (typeof policy === "string") csp = policy.slice(0, 400);
      await page
        .waitForFunction((marker) => (window as unknown as { __vsxss?: string }).__vsxss === marker, { timeout: 1_500 }, nonce)
        .catch(() => null);
      executed = (await page.evaluate(() => (window as unknown as { __vsxss?: string }).__vsxss ?? null)) === nonce;
    } finally {
      await page.close().catch(() => null);
    }
  } finally {
    await browser.disconnect();
  }

  let findingId: string | null = null;
  if (executed && input.scanId) {
    const finding = await prisma.finding.create({
      data: {
        scanId: input.scanId,
        severity: "HIGH",
        category: "XSS",
        title: `Stored XSS executes (${view.host})`,
        description:
          "A payload submitted once executed on a later page load in a sandboxed browser. " +
          "This proves persistent script execution in the page context, not account compromise.",
        evidence: [
          `Submit URL: ${submit.toString()}`,
          `View URL: ${view.toString()}`,
          `Parameter: ${input.param}`,
          `Execution proof: window.__vsxss === ${nonce}`,
          csp ? `CSP: ${csp}` : "CSP: none advertised",
          "No cookies, storage or credentials were read; non-same-origin requests were blocked.",
        ].join("\n").slice(0, 4_000),
      },
      select: { id: true },
    });
    findingId = finding.id;
  }

  return {
    stored: true,
    executed,
    nonce,
    findingId,
    note: executed
      ? "Persistent execution proven with a fresh nonce on a second page load."
      : "The payload was stored but did not execute on the view page (check escaping or CSP).",
  };
}

export async function verifyReflectedXss(input: {  url: string;
  param: string;
  userId: string;
  scanId?: string | null;
}): Promise<XssVerifyResult> {
  const parsed = new URL(input.url);
  if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Only HTTP/HTTPS URLs are supported.");
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(input.param)) throw new Error("Provide one alphanumeric parameter name.");
  await assertPublicUrl(parsed.toString());

  const empty: XssVerifyResult = { url: parsed.toString(), param: input.param, csp: null, attempts: [], executed: false, findingId: null, note: "" };
  const browserUrl = process.env.BROWSER_CDP_URL?.trim();
  if (!browserUrl) {
    return { ...empty, note: "Browser worker is not configured (BROWSER_CDP_URL)." };
  }

  const attempts: XssAttempt[] = [];
  let csp: string | null = null;
  const puppeteer = await import("puppeteer-core");
  const browser = await puppeteer.connect({ browserURL: await resolvableBrowserUrl(browserUrl), defaultViewport: { width: 1280, height: 800 } });
  try {
    for (const attempt of buildAttemptPayloads().slice(0, MAX_ATTEMPTS)) {
      const page = await browser.newPage();
      try {
        await page.setRequestInterception(true);
        page.on("request", (request) => {
          try {
            if (sameOriginAllowed(request.url(), parsed.origin)) void request.continue();
            else void request.abort();
          } catch {
            /* request already handled */
          }
        });
        page.on("dialog", (dialog) => void dialog.dismiss().catch(() => null));

        const target = new URL(parsed.toString());
        target.searchParams.set(input.param, attempt.payload);
        const response = await page.goto(target.toString(), { waitUntil: "domcontentloaded", timeout: NAV_TIMEOUT_MS });
        const headers = response?.headers() ?? {};
        const policy = headers["content-security-policy"];
        if (typeof policy === "string" && policy.length) csp = policy.slice(0, 400);

        // Event-driven payloads (img onerror) need a bounded chance to fire.
        await page
          .waitForFunction((nonce) => (window as unknown as { __vsxss?: string }).__vsxss === nonce, { timeout: 1_500 }, attempt.nonce)
          .catch(() => null);
        const observed = await page.evaluate(() => (window as unknown as { __vsxss?: string }).__vsxss ?? null);
        const content = await page.content();
        const reflectedRaw = content.includes(attempt.nonce);
        attempts.push({ nonce: attempt.nonce, payload: attempt.payload, executed: observed === attempt.nonce, reflectedRaw });
      } catch (error) {
        attempts.push({ nonce: attempt.nonce, payload: attempt.payload, executed: false, reflectedRaw: false, error: (error as Error).message.slice(0, 200) });
      } finally {
        await page.close().catch(() => null);
      }
      if (attempts.some((entry) => entry.executed)) break;
    }
  } finally {
    await browser.disconnect();
  }

  const executed = attempts.some((entry) => entry.executed);
  let findingId: string | null = null;
  if (executed && input.scanId) {
    const winning = attempts.find((entry) => entry.executed)!;
    const evidence = [
      `Reflected XSS executes at ${parsed.toString()} [${input.param}]`,
      `Payload: ${winning.payload}`,
      `Execution proof: window.__vsxss === ${winning.nonce} (fresh nonce returned by inline JS)`,
      `Raw reflection observed in DOM: ${winning.reflectedRaw ? "yes" : "no"}`,
      csp ? `CSP: ${csp}` : "CSP: none advertised",
      "No cookies, storage or credentials were read; all non-same-origin requests were blocked.",
    ].join("\n").slice(0, 4_000);
    const finding = await prisma.finding.create({
      data: {
        scanId: input.scanId,
        severity: "HIGH",
        category: "XSS",
        title: `Reflected XSS executes (${parsed.host} [${input.param}])`,
        description:
          "A reflected payload executed in a sandboxed browser: a fresh nonce set by inline JavaScript was observed, " +
          "with all non-same-origin subrequests blocked. This proves script execution in the page context, not account compromise.",
        evidence,
      },
      select: { id: true },
    });
    findingId = finding.id;
  }

  const note = executed
    ? "Execution proven with a fresh nonce in a sandboxed browser; external requests were blocked."
    : attempts.some((entry) => entry.reflectedRaw)
      ? "The payload was reflected but did not execute (check CSP or context). Not treated as a successful exploit."
      : attempts[0]?.error
        ? `The page could not be verified: ${attempts[0]!.error}`
        : "No reflection or execution was observed.";

  return { url: parsed.toString(), param: input.param, csp, attempts, executed, findingId, note };
}
