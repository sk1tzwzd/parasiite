/**
 * Cloudflare / bot-wall detection.
 *
 * When a target sits behind an interactive challenge (Cloudflare "Just a
 * moment...", DataDome, PerimeterX, Akamai, or a captcha interstitial), every
 * scanner request is answered with a short static HTML page and a non-2xx
 * status. Two things go wrong if we ignore it:
 *
 *   1. SQLMap spends its whole budget on "content is heavily dynamic" retries
 *      and structural-stability analysis against the challenge page, then times
 *      out — producing zero coverage and a confusing "timed out" error.
 *   2. The site gets scanned, but the report reads as "no vulnerabilities"
 *      when in fact nothing past the edge was ever tested.
 *
 * Detecting the wall lets us skip work that cannot possibly succeed and say so
 * explicitly in the evidence and findings.
 */

import type { FindingInput } from "../types";

const CHALLENGE_BODY_PATTERNS: RegExp[] = [
  /just a moment\.{0,3}/i,
  /checking your browser/i,
  /cf-browser-verification/i,
  /cdn-cgi\/challenge-platform/i,
  /enable javascript and cookies to continue/i,
  /verify you are human/i,
  /attention required!?\s*\|\s*cloudflare/i,
  /ddos protection by/i,
  /perimeterx|px-captcha|_pxhd/i,
  /datadome/i,
];

const CHALLENGE_HEADER_PATTERNS: Array<[string, RegExp]> = [
  ["cf-mitigated", /challenge/i],
  ["cf-chl-bypass", /.*/],
  ["x-datadome", /.*/],
  ["x-px", /.*/],
];

/** Edge/CDN brands we can name in the report when a wall is detected. */
function vendorOf(body: string, headers: Record<string, string>): string | null {
  const all = body.toLowerCase();
  if (headers["cf-ray"] || headers["cf-mitigated"] || /cloudflare|cdn-cgi/.test(all)) return "Cloudflare";
  if (headers["x-datadome"] || /datadome/.test(all)) return "DataDome";
  if (headers["x-px"] || /perimeterx/.test(all)) return "PerimeterX";
  if (/akamai|reference #\d+\.[0-9a-f]+/.test(all)) return "Akamai";
  return null;
}

export type ChallengeWall = {
  /** Human-readable vendor, e.g. "Cloudflare". */
  vendor: string;
  status: number;
  /** Short cue that triggered detection, for the evidence block. */
  cue: string;
};

/**
 * Returns a ChallengeWall when the response is an interactive bot challenge
 * rather than real site content, otherwise null.
 *
 * A 403 from a plain misconfiguration or an app-level "access denied" page is
 * *not* treated as a wall — we require either a challenge-specific response
 * header or a recognised interstitial body marker.
 */
export function detectChallengeWall(
  status: number,
  body: string,
  headers: Record<string, string>
): ChallengeWall | null {
  const headerCue = CHALLENGE_HEADER_PATTERNS.find(([name, re]) =>
    headers[name] ? re.test(headers[name]!) : false
  );
  const bodyCue = CHALLENGE_BODY_PATTERNS.find((re) => re.test(body));
  if (!headerCue && !bodyCue) return null;

  // Status alone is enough once a genuine challenge marker is present; a 2xx
  // interstitial still counts (some vendors serve the shell with 200).
  const vendor = vendorOf(body, headers) ?? "an edge bot-protection service";
  return {
    vendor,
    status,
    cue: headerCue ? `header ${headerCue[0]}` : `body marker /${bodyCue!.source.slice(0, 40)}/`,
  };
}

/** Evidence lines describing a detected wall, for the scan transcript. */
export function challengeWallEvidence(wall: ChallengeWall): string[] {
  return [
    `Bot protection detected: ${wall.vendor} returned an interactive challenge (HTTP ${wall.status}, ${wall.cue}).`,
    "Requests from this scanner's egress IP are answered with the challenge interstitial, not site content.",
    "Coverage note: content-level tests (injection, crawl, auth, upload) could not reach the application.",
  ];
}

/** A finding that makes the coverage gap explicit instead of silently clean. */
export function challengeWallFinding(wall: ChallengeWall): FindingInput {
  return {
    title: `Scan could not reach the application — ${wall.vendor} bot challenge blocked all requests`,
    severity: "INFO",
    category: "Scan Coverage",
    description:
      `The target is fronted by ${wall.vendor} bot protection, which answered this scan with an ` +
      `interactive challenge page (HTTP ${wall.status}) instead of the application. ` +
      "Known-vulnerability templates, injection probes and authenticated crawl all ran against the " +
      "challenge interstitial, so this report reflects only header/TLS posture and edge behaviour. " +
      "An empty or low-risk result here does NOT mean the application is free of vulnerabilities.",
    evidence:
      `Vendor: ${wall.vendor}\nChallenge status: HTTP ${wall.status}\nDetection cue: ${wall.cue}\n` +
      "Every request from the scanner egress IP received the challenge, including with a desktop browser User-Agent.",
    remediation:
      "To assess the application itself, allowlist the scanner's egress IP at the edge, supply an " +
      "authenticated session (custom headers / cookie) that already passed the challenge, or scan a " +
      "staging environment without bot protection. Keep the bot protection in place for production traffic.",
    references: [
      "https://developers.cloudflare.com/waf/tools/challenge-passage/",
      "https://owasp.org/www-project-web-security-testing-guide/",
    ],
  };
}
