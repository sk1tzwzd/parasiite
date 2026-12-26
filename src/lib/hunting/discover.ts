/**
 * Keyword-driven attack-surface discovery for admin vuln hunts.
 *
 * Given keywords like "crypto casino" or "meme coin exchange", ask the
 * analysis engine (DeepSeek via the Anthropic-compatible client) for plausible
 * official domains of small crypto properties, then verify every candidate
 * live before it counts: reachable, real crypto/gambling content, and not
 * behind an interactive bot challenge (challenge-wall aware).
 *
 * Candidates are guesses until verified — nothing is scanned blind.
 */

import { getClient, CLAUDE_MODEL } from "../claude";
import Anthropic from "@anthropic-ai/sdk";
import { detectChallengeWall } from "../scanners/challenge-wall";
import { assertPublicUrl } from "../scanners/ssrf";
import { probePort, resolvePublicHost } from "../scanners/net-probe";

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const REQUEST_TIMEOUT_MS = 12_000;

/** Where a hunt target came from. */
export type HuntSource =
  | "AI"
  | "SEARCH"
  | "RUNPOD"
  | "SHODAN"
  | "TARGETED"
  | "SWEEP"
  | "INTERNETDB"
  | "CT"
  | "ASSET"
  | "NETLAS"
  | "MANUAL";
export type SourceCandidate = {
  source: HuntSource;
  hostname: string;
  /** Absolute service URL for infrastructure results. */
  url?: string;
  port?: number;
  serviceType?: string;
  banner?: string;
  assetId?: string;
};

export type VerifiedTarget = {
  url: string;
  hostname: string;
  classification: string;
  verifyNote: string;
  source: HuntSource;
  serviceType?: string;
  port?: number;
  assetId?: string;
};

/** Extract bare hostnames from a model response (one per line or JSON array). */
function parseHostnames(text: string): string[] {
  const out: string[] = [];
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  let domains: string[] = [];
  if (start >= 0 && end > start) {
    try {
      const parsed = JSON.parse(text.slice(start, end + 1)) as { domains?: string[] };
      domains = Array.isArray(parsed.domains) ? parsed.domains : [];
    } catch {
      domains = [];
    }
  }
  if (!domains.length) {
    // Fallback: bare-hostname-per-line format.
    domains = text.split(/\r?\n/).map((l) => l.trim());
  }
  for (const d of domains) {
    const host = String(d)
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .replace(/^www\./, "")
      .replace(/\/.*$/, "")
      .replace(/[^a-z0-9.-]/g, "");
    if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/.test(host) && host.length <= 253 && !out.includes(host)) {
      out.push(host);
    }
  }
  return out;
}

/** Ask the analysis engine for candidate domains matching the keywords. */
export async function discoverCandidates(
  keywords: string,
  want: number
): Promise<SourceCandidate[]> {
  const anthropic = getClient();
  const message = await anthropic.messages.create({
    model: CLAUDE_MODEL,
    max_tokens: 1500,
    system: `You discover attack-surface candidates for an authorized security assessment.
Input: a niche description (e.g. "small crypto casino", "AI startup with GPU clusters",
"job board", "fitness SaaS", "file-sharing service").
Return ONLY JSON: {"domains":["example.com", ...]}
Rules:
- Respond in English only.
- Real, currently-operating public websites matching the niche. Prefer smaller/lesser-known
  properties (small companies, side projects, niche services) — those are the assessment targets.
- Bare hostnames only, no paths, no scheme, no www.
- At most ${want * 2} domains. No markdown, no prose outside JSON.`,
    messages: [{ role: "user", content: keywords.slice(0, 300) }],
  });
  const text = message.content
    .filter((b): b is Anthropic.TextBlock => b.type === "text")
    .map((b) => b.text)
    .join("\n");
  return parseHostnames(text)
    .slice(0, want * 2)
    .map((hostname) => ({ source: "AI" as HuntSource, hostname }));
}

type ShodanMatch = {
  ip_str?: string;
  port?: number;
  hostnames?: string[];
  product?: string;
  data?: string;
  http?: { title?: string };
};

export function shodanConfigured(): boolean {
  return !!process.env.SHODAN_API_KEY?.trim();
}

/**
 * Ports worth probing on a discovered host. Kept in one place so passive
 * (Shodan) results, the active sweep, and service classification agree.
 */
export const AI_INFRA_PORTS = [
  2375, 2376, 5000, 5001, 6443, 8000, 8001, 8002, 8188, 8265, 8888, 8889, 10250, 11434, 30000,
] as const;

/** Service family inferred from a Shodan port/product/title, not a model guess. */
function classifyService(port: number, hay: string): string | null {
  if (/ray dashboard|ray_version|ray\b/.test(hay) || port === 8265) return "Ray";
  if (/jupyter|jupyterlab/.test(hay) || port === 8888 || port === 8889) return "Jupyter";
  if (/ollama/.test(hay) || port === 11434) return "Ollama";
  if (/comfyui/.test(hay) || port === 8188) return "ComfyUI";
  if (/mlflow/.test(hay) || port === 5000) return "MLflow";
  if (/triton/.test(hay) || port === 8001 || port === 8002) return "Triton";
  if (/vllm|text generation inference|\btgi\b|localai|sglang/.test(hay)) return "OpenAI-compatible";
  if (port === 8000 || port === 8080 || port === 3000 || port === 30000) return "OpenAI-compatible";
  if (/kubelet/.test(hay) || port === 10250) return "Kubelet";
  if (/docker/.test(hay) || port === 2375 || port === 2376) return "Docker Engine";
  if (/kubernetes/.test(hay) || port === 6443) return "Kubernetes API";
  return null;
}

export function serviceScheme(port: number): "http" | "https" {
  return [443, 6443, 8443, 10250, 2376].includes(port) ? "https" : "http";
}

/**
 * Discover exposed AI/GPU services using Shodan's indexed data. This is passive
 * internet search, not a blind internet-wide port scan. Without a key we return
 * an empty list; callers must surface that instead of pretending AI guesses are
 * equivalent to real service discovery.
 */
export async function discoverInfraCandidates(
  keywords: string,
  want: number
): Promise<SourceCandidate[]> {
  const key = process.env.SHODAN_API_KEY?.trim();
  if (!key) return [];

  const baseQuery =
    process.env.SHODAN_HUNT_QUERY?.trim() ||
    `(${AI_INFRA_PORTS.map((p) => `port:${p}`).join(" OR ")})`;
  const keywordFilter = keywords.trim().replace(/["\\]/g, " ").slice(0, 120);
  const query = keywordFilter ? `${baseQuery} ${keywordFilter}` : baseQuery;
  const params = new URLSearchParams({
    key,
    query,
    minify: "true",
    limit: String(Math.min(Math.max(want * 5, 25), 100)),
  });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  try {
    const res = await fetch(`https://api.shodan.io/shodan/host/search?${params}`, {
      signal: controller.signal,
      headers: { Accept: "application/json" },
    });
    if (!res.ok) return [];
    const data = (await res.json()) as { matches?: ShodanMatch[] };
    const out: SourceCandidate[] = [];
    const seen = new Set<string>();
    for (const m of data.matches ?? []) {
      let host = (m.hostnames ?? []).find((h) => /^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(h)) || m.ip_str;
      if (!host) continue;
      host = host.toLowerCase().replace(/^www\./, "");
      const port = Number(m.port ?? 0);
      if (!port) continue;
      const key = `${host}:${port}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const hay = `${m.product ?? ""} ${m.http?.title ?? ""} ${m.data ?? ""}`.toLowerCase().slice(0, 4000);
      const serviceType = classifyService(port, hay);
      out.push({
        source: "SHODAN",
        hostname: host,
        port,
        url: `${serviceScheme(port)}://${host}:${port}/`,
        serviceType: serviceType ?? undefined,
        banner: `${m.product ?? ""} ${m.http?.title ?? ""}`.trim().slice(0, 160),
      });
      if (out.length >= want * 3) break;
    }
    return out;
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

/** Verify an infrastructure candidate is still publicly reachable on its port. */
export async function verifyInfraCandidate(
  candidate: SourceCandidate
): Promise<VerifiedTarget | null> {
  if (!candidate.url || !candidate.port) return null;
  try {
    const safe = await assertPublicUrl(candidate.url);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    let httpFailed = false;
    try {
      // 401/403 still confirms a live service; authorization material is not bypassed.
      const res = await fetch(safe, {
        signal: controller.signal,
        redirect: "manual",
        headers: { "User-Agent": UA, Accept: "*/*" },
      });
      if (res.status >= 500) return null;
      // Drain the body so the socket is released; the status is the signal.
      await res.text().catch(() => "");
      // A bare 404/410 at "/" is usually unrelated junk (NVRs, random :8000
      // apps). Verify with a service signature before spending a scan slot.
      if (res.status === 404 || res.status === 410) {
        const probes: Array<[string, RegExp, string]> = [
          ["/api/status", /"last_activity"/, "Jupyter"],
          ["/api/tags", /"models"\s*:/, "Ollama"],
          ["/api/version", /ray_version|rayVersion/i, "Ray"],
          ["/v1/models", /"object"\s*:\s*"list"/, "OpenAI-compatible"],
          ["/system_stats", /"system"/, "ComfyUI"],
        ];
        const base = candidate.url.replace(/\/+$/, "");
        let matched: string | null = null;
        for (const [p, re, label] of probes) {
          const c = new AbortController();
          const t = setTimeout(() => c.abort(), 5_000);
          try {
            const r = await fetch(`${base}${p}`, { signal: c.signal, redirect: "manual", headers: { "User-Agent": UA, Accept: "*/*" } });
            const body = r.status === 200 ? (await r.text()).slice(0, 8_000) : "";
            if (r.status === 200 && re.test(body)) {
              matched = label;
              break;
            }
          } catch {
            /* try next signature */
          } finally {
            clearTimeout(t);
          }
        }
        if (!matched) return null;
        return {
          url: candidate.url,
          hostname: candidate.hostname,
          classification: matched,
          verifyNote: `${matched} signature matched on port ${candidate.port} · HTTP 200`,
          source: candidate.source,
          serviceType: matched,
          port: candidate.port,
          assetId: candidate.assetId,
        };
      }
      return {
        url: candidate.url,
        hostname: candidate.hostname,
        classification: candidate.serviceType ?? "AI_INFRA",
        verifyNote: `${candidate.serviceType ?? "AI/infrastructure"} on port ${candidate.port} · HTTP ${res.status}${candidate.banner && candidate.banner !== "open port" ? ` · ${candidate.banner}` : ""}`,
        source: candidate.source,
        serviceType: candidate.serviceType,
        port: candidate.port,
        assetId: candidate.assetId,
      };
    } catch {
      httpFailed = true;
    } finally {
      clearTimeout(timer);
    }
    // Non-HTTP services (SSH, Redis) answer with their own protocol, which the
    // HTTP client cannot parse. Confirm the port itself is still reachable.
    if (!httpFailed || !(await probePort(candidate.hostname, candidate.port, 4_000))) return null;
    return {
      url: candidate.url,
      hostname: candidate.hostname,
      classification: candidate.serviceType ?? "AI_INFRA",
      verifyNote: `non-HTTP service reachable on port ${candidate.port}`,
      source: candidate.source,
      serviceType: candidate.serviceType,
      port: candidate.port,
      assetId: candidate.assetId,
    };
  } catch {
    return null;
  }
}

/** Ports probed in parallel per host during a sweep. */
const SWEEP_CONCURRENCY = 8;
/** Short TCP timeout — a sweep is a filter, not a scan. */
const SWEEP_TIMEOUT_MS = 900;

/**
 * Bounded active sweep: probe the known AI/GPU ports on hosts the hunt already
 * discovered. This is the fallback when Shodan is unconfigured, and a
 * cross-check when it is not. Only public hosts are probed (SSRF guard).
 */
export async function sweepInfraCandidates(
  hosts: string[],
  want: number
): Promise<SourceCandidate[]> {
  const out: SourceCandidate[] = [];
  const seenHosts = new Set<string>();

  for (const raw of hosts) {
    if (out.length >= want) break;
    const host = raw.trim().toLowerCase().replace(/^www\./, "");
    if (!host || seenHosts.has(host)) continue;
    seenHosts.add(host);

    try {
      await resolvePublicHost(host);
    } catch {
      continue; // private/unresolvable — never blindly probed
    }

    const open: number[] = [];
    for (let i = 0; i < AI_INFRA_PORTS.length; i += SWEEP_CONCURRENCY) {
      const batch = AI_INFRA_PORTS.slice(i, i + SWEEP_CONCURRENCY);
      const hits = await Promise.all(
        batch.map(async (port) => ((await probePort(host, port, SWEEP_TIMEOUT_MS)) ? port : null))
      );
      for (const port of hits) if (port) open.push(port);
      if (open.length > 0) break; // one service per host is enough to justify a scan
    }

    for (const port of open) {
      out.push({
        source: "SWEEP",
        hostname: host,
        port,
        url: `${serviceScheme(port)}://${host}:${port}/`,
        serviceType: classifyService(port, "") ?? undefined,
        banner: "open port",
      });
      if (out.length >= want) break;
    }
  }
  return out;
}

/** Fetch a candidate homepage with a browser UA (bot walls reject scanner UAs). */
async function fetchHome(
  url: string
): Promise<{ status: number; body: string; headers: Record<string, string> } | null> {
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": UA, Accept: "text/html,application/xhtml+xml,*/*;q=0.8" },
    });
    const body = (await res.text().catch(() => "")).slice(0, 80_000);
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => (headers[k.toLowerCase()] = v));
    return { status: res.status, body, headers };
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

/**
 * Classify site content. Crypto/gambling niches get specific labels (used for
 * hunt ranking); everything else gets a generic but honest one. We no longer
 * reject non-crypto sites — hunts can target ANY niche.
 */
function classify(body: string, title: string): VerifiedTarget["classification"] {
  const hay = `${title} ${body}`.toLowerCase();
  const casino = /\b(casino|slots?|blackjack|roulette|poker|bet(ting)?|wager|dice game|crash game|provably fair)\b/.test(hay);
  const exchange = /\b(exchange|swap|orderbook|liquidity|dex|cex)\b/.test(hay);
  const meme = /\b(meme coin|memecoin|presale|pump|moon shot|token launch|airdrop|dogecoin|shiba|pepe)\b/.test(hay);
  const crypto = /\b(crypto|bitcoin|btc|ethereum|eth|usdt|usdc|wallet|web3|metamask|blockchain|token)\b/.test(hay);
  const aiInfra = /\b(gpu|cuda|nvidia|inference|fine-?tun|ray|jupyter|ollama|vllm|kubernetes|training cluster|ai infra)\b/.test(hay);
  if (meme) return "MEMECOIN";
  if (casino) return "CASINO";
  if (exchange && crypto) return "EXCHANGE";
  if (crypto) return "CRYPTO";
  if (aiInfra) return "AI_INFRA";
  if (/<title[^>]*>\s*\S/.test(body) || body.length > 2_000) return "SITE";
  return "UNKNOWN";
}

/**
 * Verify one candidate: reachable, real crypto content, not behind a bot wall.
 * Returns null when the candidate should be discarded (unreachable, generic,
 * or walled — walled targets are kept but flagged, see HuntTarget rows).
 */
export async function verifyCandidate(
  hostname: string,
  source: HuntSource = "AI",
  assetId?: string
): Promise<VerifiedTarget | { walled: true; hostname: string; vendor: string } | null> {
  const url = `https://${hostname}/`;
  // SSRF guard first — never fetch an unvalidated target.
  try {
    await assertPublicUrl(url);
  } catch {
    return null;
  }
  const res = await fetchHome(url);
  if (!res) return null;
  if (res.status >= 400) return null;

  const title = res.body.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]?.trim() ?? "";
  const wall = detectChallengeWall(res.status, res.body, res.headers);
  if (wall) {
    return { walled: true, hostname, vendor: wall.vendor };
  }

  const classification = classify(res.body, title);
  if (classification === "UNKNOWN") return null; // unreachable shells, blank pages

  return {
    url,
    hostname,
    classification,
    verifyNote: `${classification} - "${title.slice(0, 80) || "(no title)"}" (HTTP ${res.status})`,
    source,
    assetId,
  };
}
