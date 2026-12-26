/**
 * VSL / offer "swipe" check — can this sales page be stolen?
 *
 * For a video-sales-letter style page, extracts what a swipe needs (video URL,
 * headline, sales copy, offer/price, checkout links) and tests whether the
 * video file itself is directly downloadable (status, content-type, size) —
 * the core "stealable" signal. Also records lead-capture fields and common
 * copy-protection tricks (right-click/selection blocking).
 *
 * Bounded and read-only: at most five small GETs (no bodies) plus parsing of
 * already-crawled text.
 */

import type { FindingInput } from "../types";
import { assertPublicUrl } from "./ssrf";
import { pace, withNet, type NetContext } from "./net-options";

const TIMEOUT_MS = 15_000;
const MAX_VIDEOS = 5;
const MAX_TEXT = 1_500_000;
const MAX_COPY = 1_500;

const MEDIA_RE = /(?:https?:)?\/\/[^\s"'<>]+?\.(?:mp4|m3u8|webm|mov|m4v)(?:\?[^\s"'<>]*)?/gi;
const VIDEO_TAG_RE = /<(?:video|source)\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
const IFRAME_RE = /<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
const EMBED_HOST_RE = /youtube\.com|youtu\.be|vimeo\.com|wistia|jwplayer|vturb|vidalytics|panda\.video|fast\.wistia/i;
const CTA_RE = /<(?:a|button)\b[^>]*\b(?:href\s*=\s*["']([^"']+)["'])?[^>]*>([^<]{0,120})</gi;
const CTA_HINT_RE = /(order|checkout|buy|start|enroll|sign\s?up|get\s+(it|access|started)|purchase|claim|add to cart|join)/i;
const PRICE_RE = /\$\s?\d[\d,.]*(?:\s?(?:usd|one[- ]time|per month|\/mo))?/gi;
const PROTECT_RE = { contextmenu: /oncontextmenu/i, selectstart: /onselectstart/i, userSelect: /user-select\s*:\s*none/i };

function textOf(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

async function checkMedia(url: string, ctx: NetContext): Promise<"downloadable" | "linked" | "blocked"> {
  const safe = await assertPublicUrl(url).catch(() => null);
  if (!safe) return "blocked";
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(safe.toString(), {
      signal: controller.signal,
      redirect: "follow",
      headers: { "User-Agent": "PARASIITE-Scanner/1.0 (+authorized scan)", Accept: "*/*", Range: "bytes=0-0" },
    });
    // Do not read the body; headers decide.
    await res.body?.cancel().catch(() => null);
    const ctype = (res.headers.get("content-type") ?? "").toLowerCase();
    const len = Number(res.headers.get("content-length") ?? 0);
    // A ranged reply reports 1 byte in Content-Length; the real size is in Content-Range.
    const rangeTotal = Number((res.headers.get("content-range") ?? "").split("/")[1] ?? "") || len;
    const isMediaCtype =
      /^(video\/|application\/(octet-stream|vnd\.apple\.mpegurl|x-mpegurl|mpegurl)|binary\/octet-stream)/.test(ctype);
    // Empty content-type falls back to the URL extension; an HTML error page does not count.
    const mediaType =
      isMediaCtype || (ctype === "" && /\.(mp4|m3u8|webm|mov|m4v)(\?|$)/i.test(safe.toString()));
    if ((res.status === 200 || res.status === 206) && mediaType && (rangeTotal === 0 || rangeTotal > 100_000)) {
      return "downloadable";
    }
    return "linked";
  } catch {
    return "blocked";
  } finally {
    clearTimeout(timer);
  }
}

export type VslSwipeResult = {
  detected: boolean;
  verdict: "SWIPEABLE" | "PARTIAL" | "PROTECTED";
  videos: Array<{ url: string; kind: "file" | "embed"; state: "downloadable" | "linked" | "blocked" | "embedded" }>;
  headline: string;
  prices: string[];
  ctas: string[];
  forms: number;
  protection: string[];
  evidenceLines: string[];
  findings: FindingInput[];
};

/** Analyze one page set for VSL swipe-ability. Never throws. */
export async function probeVslSwipe(
  origin: URL,
  bodies: string[],
  ctx: NetContext
): Promise<VslSwipeResult> {
  const result: VslSwipeResult = {
    detected: false,
    verdict: "PROTECTED",
    videos: [],
    headline: "",
    prices: [],
    ctas: [],
    forms: 0,
    protection: [],
    evidenceLines: [],
    findings: [],
  };
  const hay = bodies.join("\n").slice(0, MAX_TEXT);

  const videoUrls = new Set<string>();
  const embeds = new Set<string>();
  for (const m of hay.matchAll(VIDEO_TAG_RE)) videoUrls.add(m[1]!);
  for (const m of hay.matchAll(MEDIA_RE)) videoUrls.add(m[0]);
  for (const m of hay.matchAll(IFRAME_RE)) {
    const src = m[1]!;
    if (EMBED_HOST_RE.test(src)) embeds.add(src);
  }

  const headline =
    hay.match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/i)?.[1]?.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 160) ??
    hay.match(/<title[^>]*>([^<]{1,160})<\/title>/i)?.[1]?.trim() ??
    "";
  result.headline = headline;

  const prices = [...hay.matchAll(PRICE_RE)].map((m) => m[0].trim()).slice(0, 6);
  result.prices = [...new Set(prices)];

  const ctas: string[] = [];
  for (const m of hay.matchAll(CTA_RE)) {
    const label = m[2]?.trim() ?? "";
    if (label && CTA_HINT_RE.test(label)) ctas.push(label.slice(0, 80));
  }
  result.ctas = [...new Set(ctas)].slice(0, 8);
  result.forms = (hay.match(/<form\b/gi) ?? []).length;

  for (const [name, re] of Object.entries(PROTECT_RE)) {
    if (re.test(hay)) result.protection.push(name);
  }

  const hasVideo = videoUrls.size > 0 || embeds.size > 0;
  result.detected = hasVideo;
  if (!hasVideo) {
    result.evidenceLines.push("No video detected — not a VSL page (or video loads only after interaction).");
    return result;
  }

  // Check up to five direct media URLs (relative resolved against origin).
  let checked = 0;
  for (const raw of videoUrls) {
    if (checked >= MAX_VIDEOS) break;
    let url: string;
    try {
      url = new URL(raw, origin).toString();
    } catch {
      continue;
    }
    if (!/^https?:/i.test(url)) continue;
    checked++;
    const state = await checkMedia(url, ctx);
    result.videos.push({ url, kind: "file", state });
  }
  for (const src of [...embeds].slice(0, 3)) {
    result.videos.push({ url: src, kind: "embed", state: "embedded" });
  }

  const downloadable = result.videos.filter((v) => v.state === "downloadable");
  const embedsOnly = downloadable.length === 0 && result.videos.some((v) => v.kind === "embed");
  result.verdict = downloadable.length > 0 ? "SWIPEABLE" : embedsOnly ? "PARTIAL" : "PROTECTED";

  result.evidenceLines.push(
    `VSL detected: ${result.videos.length} video source(s); downloadable: ${downloadable.length}; embedded players: ${result.videos.filter((v) => v.kind === "embed").length}.`
  );
  if (result.headline) result.evidenceLines.push(`Headline: "${result.headline}"`);
  if (result.prices.length) result.evidenceLines.push(`Prices: ${result.prices.join(" | ")}`);
  if (result.ctas.length) result.evidenceLines.push(`CTAs: ${result.ctas.join(" | ")}`);
  result.evidenceLines.push(`Lead forms on page: ${result.forms}; copy protection: ${result.protection.length ? result.protection.join(", ") : "none"}`);

  const copy = textOf(hay).slice(0, MAX_COPY);
  if (result.verdict === "SWIPEABLE" && downloadable.length) {
    result.findings.push({
      title: `VSL swipeable: video file directly downloadable (${downloadable.length})`,
      severity: "MEDIUM",
      category: "VSL / Offer swipe",
      description:
        "The sales page's video is a plain media file that anyone can download, and the page copy is readable text. This offer can be cloned (video + copy + funnel) with one page save and one file download.",
      evidence: [
        `Downloadable video URL(s):`,
        ...downloadable.slice(0, 3).map((v) => `  - ${v.url}`),
        ``,
        result.evidenceLines.join("\n"),
        ``,
        `Copy excerpt:\n${copy.slice(0, 700)}`,
      ].join("\n").slice(0, 3800),
      remediation:
        "To protect a VSL: serve video via a player with signed/expiring URLs (Wistia, Vimeo domain-privacy, signed HLS) and keep checkout offers behind the funnel rather than plain links.",
      references: ["https://www.wistia.com/", "https://vimeo.com/features/privacy"],
    });
  } else if (result.verdict === "PARTIAL") {
    result.findings.push({
      title: "VSL uses an embedded player but copy is readable",
      severity: "INFO",
      category: "VSL / Offer swipe",
      description:
        "The page copy can be copied and the offer/CTA structure is visible, but the video is hosted in an embedded player (no direct media URL) — the video is harder to lift without downloading the embed.",
      evidence: result.evidenceLines.join("\n").slice(0, 3800),
      remediation: "Embedded players discourage casual theft but do not prevent page-copy cloning; consider funnel gating to protect the full offer.",
      references: [],
    });
  }
  return result;
}
