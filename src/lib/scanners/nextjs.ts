/**
 * Next.js surface checks (bounded, candidate-level, read-only):
 *
 *  1. Middleware auth-bypass (CVE-2025-29927): requests a few conventional
 *     protected paths without and with the `x-middleware-subrequest` header
 *     (root `middleware` and `src/middleware` variants). A strict differential
 *     — baseline 401/403/3xx, header variant 2xx with a real body — is reported
 *     as a HIGH candidate, never as proof of protected data.
 *  2. Image optimizer: `/_next/image?url=…&w=64&q=75` with a same-origin asset
 *     (enabled = LOW surface note) and one arbitrary remote URL (fetched =
 *     MEDIUM SSRF-surface candidate).
 *
 * No exploit payload beyond the request header is sent; all requests go through
 * the public-address guard and share the scan's pacing/proxy context.
 */

import type { FindingInput } from "../types";
import { assertPublicUrl } from "./ssrf";
import { pace, withNet, type NetContext } from "./net-options";

const TIMEOUT_MS = 10_000;
const MAX_BODY = 80_000;
const MAX_PATHS = 3;
const DEFAULT_PATHS = ["/admin", "/dashboard", "/account"];

/** Header values used by CVE-2025-29927 for root middleware and src/middleware. */
export const MIDDLEWARE_BYPASS_HEADERS = [
  "middleware:middleware:middleware:middleware:middleware",
  "src/middleware:src/middleware:src/middleware:src/middleware:src/middleware",
] as const;

export type NextSurfaceResult = {
  detected: boolean;
  bypassCandidates: Array<{ path: string; baselineStatus: number; bypassStatus: number; variant: string }>;
  evidenceLines: string[];
  findings: FindingInput[];
};

export function looksLikeNext(html: string): boolean {
  return /\/_next\/static\/|self\.__next_f|__NEXT_DATA__|__next_f\.push/i.test(html);
}

type ProbeResponse = { status: number; location: string | null; contentType: string; body: string };

async function request(target: URL, path: string, ctx: NetContext, extraHeaders?: Record<string, string>): Promise<ProbeResponse | null> {
  const safe = await assertPublicUrl(new URL(path, target).toString()).catch(() => null);
  if (!safe) return null;
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(safe.toString(), withNet(ctx, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "User-Agent": "PARASIITE-Scanner/1.0 (+authorized scan)",
        Accept: "text/html,application/json;q=0.9,*/*;q=0.5",
        ...(extraHeaders ?? {}),
      },
    }));
    const contentType = res.headers.get("content-type") ?? "";
    const body = res.status >= 200 && res.status < 300 ? (await res.text().catch(() => "")).slice(0, MAX_BODY) : "";
    return { status: res.status, location: res.headers.get("location"), contentType, body };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function isProtectedStatus(status: number): boolean {
  return status === 401 || status === 403 || (status >= 300 && status < 400);
}

function looksLikeRealPage(res: ProbeResponse): boolean {
  if (res.status < 200 || res.status >= 300) return false;
  if (!res.body || res.body.trim().length < 200) return false;
  // A login form alone is not evidence that the protected page rendered.
  return /<html|<body|<main|<div|"props"|\{"/i.test(res.body);
}

function findSameOriginImage(html: string, target: URL): string {
  for (const match of html.matchAll(/<img[^>]+src=["']([^"']+)["']/gi)) {
    try {
      const url = new URL(match[1]!.replaceAll("&amp;", "&"), target);
      if (url.origin === target.origin && /\.(?:png|jpe?g|webp|gif|avif|svg)(?:$|\?)/i.test(url.pathname)) return url.toString();
    } catch {
      /* skip malformed */
    }
  }
  return `${target.origin}/favicon.ico`;
}

export async function probeNextSurface(
  target: URL,
  html: string,
  ctx: NetContext,
  opts?: { protectedPaths?: string[] }
): Promise<NextSurfaceResult> {
  if (!looksLikeNext(html)) return { detected: false, bypassCandidates: [], evidenceLines: [], findings: [] };
  const result: NextSurfaceResult = { detected: true, bypassCandidates: [], evidenceLines: [], findings: [] };
  const paths = [...new Set((opts?.protectedPaths?.length ? opts.protectedPaths : DEFAULT_PATHS)
    .map((p) => (p.startsWith("/") ? p : `/${p}`))
    .filter((p) => /^\/[A-Za-z0-9_./?=&-]{1,120}$/.test(p)))]
    .slice(0, MAX_PATHS);

  result.evidenceLines.push("Next.js detected in page markup (App Router/RSC or Pages Router).");

  // 1. Middleware bypass differential (CVE-2025-29927)
  let requests = 0;
  for (const path of paths) {
    const baseline = await request(target, path, ctx);
    requests++;
    if (!baseline) continue;
    const baselineProtected = isProtectedStatus(baseline.status);
    for (const variant of MIDDLEWARE_BYPASS_HEADERS) {
      if (requests >= MAX_PATHS * 3) break;
      const bypass = await request(target, path, ctx, { "x-middleware-subrequest": variant });
      requests++;
      if (!bypass) continue;
      if (baselineProtected && looksLikeRealPage(bypass)) {
        const variantLabel = variant.startsWith("src/") ? "src/middleware" : "middleware";
        result.bypassCandidates.push({ path, baselineStatus: baseline.status, bypassStatus: bypass.status, variant: variantLabel });
        result.evidenceLines.push(
          `Middleware bypass differential on ${path}: baseline HTTP ${baseline.status} → HTTP ${bypass.status} with x-middleware-subrequest (${variantLabel} variant, ${bypass.body.length} body chars).`
        );
        result.findings.push({
          title: "Next.js middleware auth-bypass candidate (CVE-2025-29927)",
          severity: "HIGH",
          category: "Next.js",
          description:
            `Requesting ${path} without the header returned HTTP ${baseline.status}, while the same request with the ` +
            "x-middleware-subrequest header returned a rendered 2xx response. Next.js versions before 15.2.3, 14.2.25, 13.5.9 and 12.3.5 " +
            "can skip middleware when this header is present, bypassing auth enforced only in middleware. This is a differential candidate: " +
            "confirm the returned page contains data that should require authentication.",
          evidence:
            `GET ${new URL(path, target).toString()}\nBaseline: HTTP ${baseline.status}${baseline.location ? ` → ${baseline.location}` : ""}\n` +
            `With x-middleware-subrequest: ${variant}\nResult: HTTP ${bypass.status}, content-type ${bypass.contentType || "?"}, ${bypass.body.length} body chars.\n` +
            "No cookies or authenticated state were used.",
          remediation:
            "Upgrade Next.js to 15.2.3 / 14.2.25 / 13.5.9 / 12.3.5 or later, and enforce authorization inside route handlers, Server Actions and data access rather than in middleware alone.",
          references: [
            "https://github.com/advisories/GHSA-f82v-jwr5-mffw",
            "https://nextjs.org/blog/cve-2025-29927",
          ],
        });
        break;
      }
    }
  }
  if (result.bypassCandidates.length === 0) {
    result.evidenceLines.push(
      `Middleware bypass differential: none seen on ${paths.join(", ") || "(no paths)"} (baseline vs x-middleware-subrequest). Absence is not proof the app is patched.`
    );
  }

  // 2. Image optimizer surface
  const imageUrl = findSameOriginImage(html, target);
  const optimizerPath = (url: string) => `/_next/image?url=${encodeURIComponent(url)}&w=64&q=75`;
  const local = await request(target, optimizerPath(imageUrl), ctx, { Accept: "image/*,*/*;q=0.5" });
  if (local && local.status === 200 && /^image\//i.test(local.contentType)) {
    result.evidenceLines.push(`Image optimizer enabled: /_next/image served ${new URL(imageUrl).pathname} (HTTP 200, ${local.contentType}).`);
    const remote = await request(target, optimizerPath("https://example.com/"), ctx, { Accept: "image/*,*/*;q=0.5" });
    const remoteStatus = remote?.status ?? 0;
    if (remote && remote.status === 200 && /^image\//i.test(remote.contentType)) {
      result.evidenceLines.push(`Image optimizer fetched an arbitrary remote URL (https://example.com/) → HTTP 200 ${remote.contentType}.`);
      result.findings.push({
        title: "Next.js image optimizer fetches arbitrary remote URLs (SSRF-surface candidate)",
        severity: "MEDIUM",
        category: "Next.js",
        description:
          "The Next.js image optimizer (/_next/image) accepted an arbitrary external URL and returned an image. When remotePatterns is broad " +
          "(or the optimizer is proxied on an internal network), this endpoint can be used to probe or fetch internal services (SSRF) and to consume server resources. " +
          "This check proves only that the external URL was fetched.",
        evidence: `GET ${new URL(optimizerPath("https://example.com/"), target).toString()}\nResponse: HTTP ${remoteStatus}, content-type ${remote.contentType}.`,
        remediation: "Restrict images.remotePatterns to exact trusted hosts, set images.localPatterns, and keep Next.js patched against optimizer SSRF advisories.",
        references: ["https://nextjs.org/docs/app/api-reference/components/image#remotepatterns"],
      });
    } else {
      result.evidenceLines.push(`Image optimizer external URL: HTTP ${remoteStatus || "no response"} (remote hosts limited or URL rejected).`);
    }
    result.findings.push({
      title: "Next.js image optimizer endpoint exposed",
      severity: "LOW",
      category: "Next.js",
      description:
        "The Next.js image optimization endpoint (/_next/image) is reachable and served a resized same-origin image. It is an intended feature, noted because it is a server-side fetch surface to keep in mind during review.",
      evidence: `GET ${new URL(optimizerPath(imageUrl), target).toString()} → HTTP 200 ${local.contentType}.`,
      remediation: "Keep Next.js patched and restrict images.remotePatterns/localPatterns to the hosts actually used.",
      references: ["https://nextjs.org/docs/app/api-reference/components/image"],
    });
  } else {
    result.evidenceLines.push(`Image optimizer: no image response from /_next/image (HTTP ${local?.status || "no response"}).`);
  }

  return result;
}
