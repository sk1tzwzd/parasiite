import type { FindingInput } from "../types";
import { withNet, type NetContext } from "./net-options";
import { assertPublicUrl } from "./ssrf";

/**
 * Non-destructive HTTP rate-limit presence check.
 *
 * Fires a capped burst of GETs against same-origin URLs and watches for 429,
 * Retry-After, RateLimit-* headers, and common WAF/body cues. Used to warn when
 * a site has no observable throttling — DDoS / abuse traffic can drive cloud
 * hosting bills up. Does NOT apply the scanner's polite `pace()` delay (that
 * would fake "no rate limit"). Custom headers / proxies still apply via withNet.
 *
 * Wording is careful: "not observed under a capped burst", never "guaranteed absent".
 */

const UA = "PARASIITE-Scanner/1.0 (+authorized security scan; rate-limit probe)";
const REQUEST_TIMEOUT_MS = 8_000;
const BURST_COUNT = 16;
const BURST_GAP_MS = 60;
const MAX_BODY = 8_000;
const MAX_URLS = 2;

export type RateLimitProbeResult = {
  /** true = limiting observed; false = not observed; null = ambiguous / skipped */
  present: boolean | null;
  findings: FindingInput[];
  evidenceLines: string[];
  requests: number;
};

type FetchSnap = {
  status: number;
  headers: Record<string, string>;
  body: string;
  ms: number;
  error?: string;
};

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function fetchSnap(url: string, ctx?: NetContext): Promise<FetchSnap> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const started = Date.now();
  try {
    const res = await fetch(
      url,
      withNet(ctx, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": UA,
          Accept: "text/html,application/json,*/*",
          "Cache-Control": "no-cache",
        },
      })
    );
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    const body = (await res.text()).slice(0, MAX_BODY);
    return { status: res.status, headers, body, ms: Date.now() - started };
  } catch (e) {
    return {
      status: 0,
      headers: {},
      body: "",
      ms: Date.now() - started,
      error: (e as Error).message,
    };
  } finally {
    clearTimeout(timer);
  }
}

function headerSignals(headers: Record<string, string>): string[] {
  const hits: string[] = [];
  if (headers["retry-after"]) hits.push(`Retry-After: ${headers["retry-after"]}`);
  for (const [k, v] of Object.entries(headers)) {
    if (k.startsWith("x-ratelimit") || k.startsWith("ratelimit-") || k === "ratelimit") {
      hits.push(`${k}: ${v}`);
    }
  }
  return hits;
}

function bodyLooksLikeRateLimit(status: number, body: string): boolean {
  if (status === 429) return true;
  if (status === 503 && /rate.?limit|too many|throttl/i.test(body)) return true;
  return /too many requests|rate.?limit(ed|ing)?|request.?throttl|slow down|try again later|exceeded.*(quota|limit)|cf-error|attention required|checking your browser|access denied.*firewall|akamai|request blocked/i.test(
    body
  );
}

function looksLikeBotWall(status: number, body: string, headers: Record<string, string>): boolean {
  if (headers["cf-mitigated"] === "challenge") return true;
  if (/just a moment|checking your browser|cf-browser-verification|hcaptcha|recaptcha|captcha|bot.?detect|perimeterx|datadome/i.test(body)) {
    return true;
  }
  // First-response challenge pages often 403/503 with a JS interstitial
  if ((status === 403 || status === 503) && /challenge|interstitial|cdn-cgi/i.test(body)) return true;
  return false;
}

function summarizeSignals(snaps: FetchSnap[]): {
  rateLimited: boolean;
  botWall: boolean;
  details: string[];
} {
  const details: string[] = [];
  let rateLimited = false;
  let botWall = false;

  for (let i = 0; i < snaps.length; i++) {
    const s = snaps[i]!;
    if (s.error) {
      details.push(`#${i + 1} error: ${s.error} (${s.ms}ms)`);
      continue;
    }
    const hdr = headerSignals(s.headers);
    const bodyHit = bodyLooksLikeRateLimit(s.status, s.body);
    const wall = looksLikeBotWall(s.status, s.body, s.headers);
    if (wall && i === 0) botWall = true;
    if (s.status === 429 || bodyHit || hdr.length) {
      rateLimited = true;
      details.push(
        `#${i + 1} status=${s.status} ${s.ms}ms${hdr.length ? ` [${hdr.join("; ")}]` : ""}${bodyHit ? " [body rate-limit cue]" : ""}`
      );
    }
  }
  return { rateLimited, botWall, details };
}

function findingPresent(url: string, details: string[]): FindingInput {
  return {
    title: "HTTP rate limiting observed",
    severity: "INFO",
    category: "Availability / Abuse",
    description:
      "A capped burst of authorized GET requests elicited rate-limit or WAF throttle signals (HTTP 429, Retry-After / RateLimit-* headers, or common throttle body cues). " +
      "This reduces the chance that automated abuse or a DDoS spike is served unchecked and racks up cloud/hosting bills. " +
      "Confirm production rules cover APIs and expensive endpoints, not only the homepage.",
    evidence: `Probe URL: ${url}\nSignals:\n${details.slice(0, 8).map((d) => `  ${d}`).join("\n")}`,
    remediation:
      "Keep edge/CDN and application rate limits in place. Prefer per-IP and per-token budgets, challenge suspicious bursts, and set cloud budget/anomaly alerts so a spike still has a cost ceiling.",
    references: [
      "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
      "https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html",
    ],
  };
}

function findingAbsent(url: string, requests: number, statusSummary: string, gapMs = BURST_GAP_MS): FindingInput {
  return {
    title: "No HTTP rate limiting observed under capped burst",
    severity: "HIGH",
    category: "Availability / Abuse",
    description:
      `A capped burst of ${requests} authorized GET requests against the target completed without HTTP 429, Retry-After / RateLimit-* headers, or common WAF throttle cues. ` +
      "This does **not** prove rate limiting is absent everywhere (rules may kick in only at higher volume or on other paths), but under this probe none was observed. " +
      "Without edge or application throttling, automated abuse or a DDoS spike can keep being served and drive up cloud/hosting/API bills.",
    evidence: `Probe URL: ${url}\nBurst: ${requests} GETs (gap ~${gapMs}ms, no scanner polite-pacing)\nStatus mix: ${statusSummary}\nNo rate-limit headers or 429 responses observed.`,
    remediation:
      "Enable HTTP rate limiting at the edge (CDN/WAF) and/or in the app (per-IP / per-user / per-token). Combine with bot challenges for abusive patterns, cache static assets aggressively, and configure cloud budget and traffic anomaly alerts so a spike cannot silently inflate spend.",
    references: [
      "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
      "https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html",
      "https://developers.cloudflare.com/waf/rate-limiting-rules/",
    ],
  };
}

export function rateLimitEvidenceLine(result: RateLimitProbeResult): string {
  if (!result.evidenceLines.length) return "  (not run)";
  return result.evidenceLines.map((l) => (l.startsWith("  ") ? l : `  ${l}`)).join("\n");
}

/**
 * Probe up to MAX_URLS same-origin URLs with a capped GET burst.
 * Caller must only invoke when authorized + activeTests.
 */
export async function probeHttpRateLimit(opts: {
  urls: string[];
  ctx?: NetContext;
  /** Aggressive mode overrides: bigger burst, tighter gap. */
  burstCount?: number;
  burstGapMs?: number;
}): Promise<RateLimitProbeResult> {
  const burstCount = Math.max(1, Math.min(opts.burstCount ?? BURST_COUNT, 128));
  const burstGapMs = Math.max(0, opts.burstGapMs ?? BURST_GAP_MS);
  const evidenceLines: string[] = [];
  const findings: FindingInput[] = [];

  const unique: string[] = [];
  const seen = new Set<string>();
  for (const raw of opts.urls) {
    if (unique.length >= MAX_URLS) break;
    try {
      const u = await assertPublicUrl(raw);
      const key = u.origin + u.pathname;
      if (seen.has(key)) continue;
      seen.add(key);
      unique.push(u.toString());
    } catch {
      /* SSRF / bad URL — skip */
    }
  }

  if (!unique.length) {
    evidenceLines.push("Skipped — no public URL available for rate-limit probe.");
    return { present: null, findings, evidenceLines, requests: 0 };
  }

  evidenceLines.push(
    `Capped burst probe: ${burstCount} GETs per URL, ~${burstGapMs}ms gap, no polite pacing (headers/proxies still applied).`
  );

  let overallPresent: boolean | null = null;
  let totalRequests = 0;

  for (const url of unique) {
    const snaps: FetchSnap[] = [];
    // Baseline
    snaps.push(await fetchSnap(url, opts.ctx));
    totalRequests++;

    const baseline = snaps[0]!;
    if (baseline.error) {
      evidenceLines.push(`${url}: baseline failed (${baseline.error}) — skipped burst.`);
      continue;
    }

    // Ambiguous: bot wall on first request — do not claim missing RL
    if (looksLikeBotWall(baseline.status, baseline.body, baseline.headers)) {
      evidenceLines.push(
        `${url}: bot/challenge wall on first request (status ${baseline.status}) — ambiguous; not claiming missing rate limit.`
      );
      if (overallPresent === null) overallPresent = null;
      continue;
    }

    for (let i = 0; i < burstCount; i++) {
      await sleep(burstGapMs);
      snaps.push(await fetchSnap(url, opts.ctx));
      totalRequests++;
      // Early stop once we have a clear throttle signal
      const last = snaps[snaps.length - 1]!;
      if (
        last.status === 429 ||
        headerSignals(last.headers).length > 0 ||
        bodyLooksLikeRateLimit(last.status, last.body)
      ) {
        break;
      }
    }

    const { rateLimited, botWall, details } = summarizeSignals(snaps);
    const statusCounts = new Map<number, number>();
    for (const s of snaps) {
      if (!s.error) statusCounts.set(s.status, (statusCounts.get(s.status) ?? 0) + 1);
    }
    const statusSummary = Array.from(statusCounts.entries())
      .map(([st, n]) => `${st}×${n}`)
      .join(", ");

    evidenceLines.push(
      `${url}: ${snaps.length} requests; statuses [${statusSummary || "n/a"}]; rateLimited=${rateLimited}`
    );
    for (const d of details.slice(0, 6)) evidenceLines.push(`  ${d}`);

    if (botWall && !rateLimited) {
      evidenceLines.push(`  Bot wall without clear rate-limit signal — treated as ambiguous.`);
      continue;
    }

    if (rateLimited) {
      overallPresent = true;
      findings.push(findingPresent(url, details.length ? details : [`status mix: ${statusSummary}`]));
    } else {
      // Acceptable responses without throttle → absent under this burst
      const mostlyOk = snaps.every(
        (s) => s.error || (s.status >= 200 && s.status < 500 && s.status !== 429)
      );
      if (mostlyOk) {
        if (overallPresent !== true) overallPresent = false;
        findings.push(findingAbsent(url, snaps.length, statusSummary || "unknown", burstGapMs));
      } else {
        evidenceLines.push(`  Mixed/error responses without clear RL — ambiguous for this URL.`);
      }
    }
  }

  // Prefer a single HIGH (absent) or INFO (present); if both somehow appear keep both but note in evidence
  if (overallPresent === true) {
    evidenceLines.push("Outcome: rate limiting / throttle signals OBSERVED.");
  } else if (overallPresent === false) {
    evidenceLines.push(
      "Outcome: no HTTP rate limiting OBSERVED under this capped burst (not a guarantee for all paths/volumes)."
    );
  } else {
    evidenceLines.push("Outcome: inconclusive (challenge wall, errors, or no usable URL).");
  }

  return { present: overallPresent, findings, evidenceLines, requests: totalRequests };
}
