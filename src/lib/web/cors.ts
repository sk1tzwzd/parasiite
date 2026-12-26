/** One-request CORS posture check with a synthetic Origin. */
import { assertPublicUrl } from "../scanners/ssrf";

const PROBE_ORIGIN = "https://parasiite-cors.test";
const TIMEOUT_MS = 12_000;

export async function checkCors(rawUrl: string): Promise<{
  status: number;
  allowOrigin: string | null;
  allowCredentials: string | null;
  reflective: boolean;
  wildcard: boolean;
  issue: string | null;
}> {
  let current = new URL(rawUrl);
  for (let hop = 0; hop <= 2; hop++) {
    const safe = await assertPublicUrl(current.toString());
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const response = await fetch(safe, {
        redirect: "manual",
        signal: controller.signal,
        headers: { Origin: PROBE_ORIGIN, Accept: "*/*", "User-Agent": "PARASIITE-CORS/1" },
      });
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        if (!location) throw new Error("Redirect without Location.");
        current = new URL(location, safe);
        continue;
      }
      await response.text().catch(() => "");
      const allowOrigin = response.headers.get("access-control-allow-origin");
      const allowCredentials = response.headers.get("access-control-allow-credentials");
      const reflective = allowOrigin === PROBE_ORIGIN;
      const wildcard = allowOrigin === "*";
      let issue: string | null = null;
      if (wildcard && allowCredentials?.toLowerCase() === "true") {
        issue = "Wildcard ACAO with credentials=true; browsers cannot use credentials with a wildcard origin.";
      } else if (reflective && allowCredentials?.toLowerCase() === "true") {
        issue = "Arbitrary Origin is reflected with credentials=true; a cross-site caller can read authenticated responses if the endpoint trusts this origin.";
      } else if (reflective) {
        issue = "Arbitrary Origin is reflected in ACAO without credentials; usually informational.";
      }
      return { status: response.status, allowOrigin, allowCredentials, reflective, wildcard, issue };
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error("Too many redirects during CORS check.");
}
