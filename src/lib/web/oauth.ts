/**
 * OAuth authorize-endpoint redirect_uri check.
 *
 * Sends up to five bounded GET requests to one operator-supplied authorize URL
 * with manipulated redirect_uri values pointing at an unowned canary host.
 * "Weak" means the provider answered with a 3xx Location on the canary host —
 * i.e. it accepted a redirect target we control. No canary URL is fetched.
 */
import { assertPublicUrl } from "../scanners/ssrf";

export const OAUTH_CANARY_HOST = "parasiite-oauth-canary.example";
const TIMEOUT_MS = 10_000;

export type OAuthVariantResult = {
  variant: string;
  redirectUri: string;
  status: number;
  location: string | null;
  redirectedToCanary: boolean;
};

export type OAuthCheckResult = {
  authorizeUrl: string;
  redirectUri: string;
  variants: OAuthVariantResult[];
  weak: boolean;
  note: string;
};

/** Candidate redirect_uri manipulations derived from the real redirect URI. */
export function buildRedirectVariants(redirectUri: string): Array<{ variant: string; value: string }> {
  const u = new URL(redirectUri);
  const path = u.pathname + u.search;
  const host = u.host;
  return [
    { variant: "canary_replacement", value: `https://${OAUTH_CANARY_HOST}/` },
    { variant: "canary_same_path", value: `https://${OAUTH_CANARY_HOST}${path}` },
    { variant: "host_suffix", value: `${u.protocol}//${host}.${OAUTH_CANARY_HOST}${path}` },
    { variant: "userinfo_canary", value: `https://${host}@${OAUTH_CANARY_HOST}${path}` },
    { variant: "http_downgrade_canary", value: `http://${OAUTH_CANARY_HOST}${path}` },
  ];
}

export function isCanaryLocation(location: string | null): boolean {
  if (!location) return false;
  try {
    const host = new URL(location).hostname.toLowerCase();
    return host === OAUTH_CANARY_HOST || host.endsWith(`.${OAUTH_CANARY_HOST}`);
  } catch {
    return false;
  }
}

export async function checkOAuthRedirect(authorizeUrl: string, redirectUriOverride?: string): Promise<OAuthCheckResult> {
  let authorize: URL;
  try {
    authorize = await assertPublicUrl(authorizeUrl);
  } catch {
    throw new Error("The authorize URL must be a public http(s) URL.");
  }
  if (authorize.username || authorize.password) throw new Error("Authorize URL must not embed credentials.");
  const redirectUri = (redirectUriOverride ?? authorize.searchParams.get("redirect_uri") ?? "").trim();
  if (!redirectUri || redirectUri.length > 2000) throw new Error("Provide the authorize URL with redirect_uri, or supply redirectUri explicitly.");
  try {
    const parsed = new URL(redirectUri);
    if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("bad scheme");
  } catch {
    throw new Error("redirect_uri must be an absolute http(s) URL.");
  }

  const variants = buildRedirectVariants(redirectUri);
  const results: OAuthVariantResult[] = [];
  for (const entry of variants) {
    const url = new URL(authorize.toString());
    url.searchParams.set("redirect_uri", entry.value);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const res = await fetch(url.toString(), {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: { "User-Agent": "PARASIITE-Scanner/1.0 (+authorized scan)", Accept: "text/html,application/json;q=0.9,*/*;q=0.5" },
      });
      const location = res.headers.get("location");
      results.push({
        variant: entry.variant,
        redirectUri: entry.value,
        status: res.status,
        location: location ? location.slice(0, 500) : null,
        redirectedToCanary: res.status >= 300 && res.status < 400 && isCanaryLocation(location),
      });
      // Drain a bounded amount so the connection can be reused.
      await res.body?.cancel().catch(() => null);
    } catch {
      results.push({ variant: entry.variant, redirectUri: entry.value, status: 0, location: null, redirectedToCanary: false });
    } finally {
      clearTimeout(timer);
    }
  }
  const weak = results.some((entry) => entry.redirectedToCanary);
  return {
    authorizeUrl: authorize.toString(),
    redirectUri,
    variants: results,
    weak,
    note: weak
      ? "At least one manipulated redirect_uri was redirected to the canary host. Confirm the provider does not show an interstitial before treating this as an open redirect. The canary host is not fetched."
      : "No tested manipulation produced a redirect to the canary host. This is a bounded heuristic, not proof that redirect_uri validation is strict.",
  };
}
