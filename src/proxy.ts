import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { SESSION_COOKIE, verifySessionToken } from "@/lib/auth/session";
import { RATE_BUDGETS, clientIp, rateLimit } from "@/lib/rate-limit";
import { NONCE_HEADER, buildCsp, generateNonce } from "@/lib/csp";

/**
 * Pass a page request through to Next while injecting a per-request CSP nonce.
 * The nonce goes on the *request* headers (so Next's SSR tags its own inline
 * scripts) and the CSP goes on the *response* header (so the browser enforces
 * it). Used only for HTML document responses, not API/redirect/429 responses.
 */
function pageResponse(request: NextRequest, nonce: string, csp: string): NextResponse {
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set(NONCE_HEADER, nonce);
  requestHeaders.set("Content-Security-Policy", csp);
  const res = NextResponse.next({ request: { headers: requestHeaders } });
  res.headers.set("Content-Security-Policy", csp);
  return res;
}

function limited(
  req: NextRequest,
  bucketKey: string,
  budget: { limit: number; windowMs: number }
): NextResponse | null {
  const result = rateLimit(bucketKey, budget.limit, budget.windowMs);
  if (result.ok) return null;
  return NextResponse.json(
    { error: "Too many requests. Slow down and try again." },
    {
      status: 429,
      headers: {
        "Retry-After": String(result.retryAfterSec),
        "X-RateLimit-Limit": String(result.limit),
        "X-RateLimit-Remaining": "0",
      },
    }
  );
}

export async function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const ip = clientIp(request);
  const nonce = generateNonce();
  const csp = buildCsp(nonce, process.env.NODE_ENV !== "production");

  const isApp = pathname === "/app" || pathname.startsWith("/app/");
  const isApi = pathname.startsWith("/api/");
  const isLogin = pathname === "/api/auth/login";
  const isLogout = pathname === "/api/auth/logout";
  const isAuthApi = isLogin || isLogout;
  const isStripeWebhook = pathname === "/api/billing/webhook";

  // Stripe webhooks must never be rate-limited or auth-gated by IP.
  if (isStripeWebhook) {
    return NextResponse.next();
  }

  // Next.js prefetches links on hover/viewport, firing bursts of RSC requests
  // that are internal navigation, not abuse. Exempt them from the tight burst
  // gate so hovering a nav doesn't 429 the real click that follows; the
  // sustained ceiling below still bounds them.
  const isPrefetch =
    request.headers.get("next-router-prefetch") === "1" ||
    request.headers.get("purpose") === "prefetch" ||
    request.headers.get("x-purpose") === "prefetch" ||
    request.headers.get("x-middleware-prefetch") === "1";

  // Site-wide edge rate limits (marketing pages + app + API). Catches DDoS /
  // abuse floods that would otherwise be served unchecked and inflate bills.
  // Static assets are excluded via the matcher below.
  if (!isPrefetch) {
    const edgeBurstHit = limited(request, `edge-burst:${ip}`, RATE_BUDGETS.edgeBurst);
    if (edgeBurstHit) return edgeBurstHit;
  }
  const edgeHit = limited(request, `edge:${ip}`, RATE_BUDGETS.edge);
  if (edgeHit) return edgeHit;

  // Public billing checkout (GET configured + POST guest/logged-in subscribe)
  if (pathname === "/api/billing/checkout") {
    if (request.method === "GET" || request.method === "POST") {
      if (request.method === "POST") {
        const hit = limited(request, `checkout:${ip}`, { limit: 10, windowMs: 60_000 });
        if (hit) return hit;
      }
      return NextResponse.next();
    }
  }

  // Public password reset
  if (
    (pathname === "/api/auth/forgot" || pathname === "/api/auth/reset") &&
    request.method === "POST"
  ) {
    const hit = limited(request, `auth-reset:${ip}`, { limit: 8, windowMs: 60_000 });
    if (hit) return hit;
    return NextResponse.next();
  }

  // CSRF token issuer (public)
  if (pathname === "/api/csrf" && request.method === "GET") {
    return NextResponse.next();
  }

  // Public marketing lead / audit quote form
  if (pathname === "/api/leads" && request.method === "POST") {
    const hit = limited(request, `leads:${ip}`, { limit: 5, windowMs: 60_000 });
    if (hit) return hit;
    return NextResponse.next();
  }

  // Public password-protected scan share unlock
  if (pathname.startsWith("/api/share/") && pathname.endsWith("/unlock") && request.method === "POST") {
    const hit = limited(request, `share-unlock:${ip}`, { limit: 10, windowMs: 60_000 });
    if (hit) return hit;
    return NextResponse.next();
  }

  // Public armed-exploit callback sink (XSS cookie exfil, LLM exfil, shell
  // callbacks) — hit by victims/targets, never by the operator.
  if (pathname.startsWith("/api/exploits/callback")) {
    const hit = limited(request, `exploit-cb:${ip}`, { limit: 60, windowMs: 60_000 });
    if (hit) return hit;
    return NextResponse.next();
  }

  // Public XSS exfil collector — image beacon / fetch sink for armed payloads.
  if (pathname === "/api/xss-collect") {
    const hit = limited(request, `xss-cb:${ip}`, { limit: 60, windowMs: 60_000 });
    if (hit) return hit;
    return NextResponse.next();
  }

  // Anti-DDoS / abuse ceilings for all API traffic:
  // 1) short-window burst catch, 2) sustained per-minute global ceiling.
  if (isApi) {
    const burstHit = limited(request, `burst:${ip}`, RATE_BUDGETS.burst);
    if (burstHit) return burstHit;
    const globalHit = limited(request, `global:${ip}`, RATE_BUDGETS.global);
    if (globalHit) return globalHit;
  }

  if (isLogin && request.method === "POST") {
    const hit = limited(request, `login:${ip}`, RATE_BUDGETS.login);
    if (hit) return hit;
    return NextResponse.next();
  }

  if (isLogout) {
    return NextResponse.next();
  }

  if (isAuthApi) {
    return NextResponse.next();
  }

  if (!isApp && !isApi) {
    // Marketing / public HTML pages.
    return pageResponse(request, nonce, csp);
  }

  const token = request.cookies.get(SESSION_COOKIE)?.value;
  if (!token) {
    return unauthenticated(request, isApi, pathname);
  }

  const session = await verifySessionToken(token);
  if (!session) {
    return unauthenticated(request, isApi, pathname);
  }

  if (isApi) {
    const userKey = session.userId;
    if (pathname === "/api/scans" && request.method === "POST") {
      const hit = limited(request, `scans:${userKey}:${ip}`, RATE_BUDGETS.scans);
      if (hit) return hit;
    } else if (
      (pathname === "/api/chat" || pathname === "/api/assistant") &&
      request.method === "POST"
    ) {
      const hit = limited(request, `ai:${userKey}:${ip}`, RATE_BUDGETS.ai);
      if (hit) return hit;
    } else if (pathname.startsWith("/api/monitor") && request.method === "POST") {
      const hit = limited(request, `monitor:${userKey}:${ip}`, RATE_BUDGETS.monitor);
      if (hit) return hit;
    } else if (pathname === "/api/leads/generate" && request.method === "POST") {
      const hit = limited(request, `leadgen:${userKey}:${ip}`, RATE_BUDGETS.leadgen);
      if (hit) return hit;
    } else {
      const hit = limited(request, `api:${userKey}:${ip}`, RATE_BUDGETS.api);
      if (hit) return hit;
    }
    // API responses: pass through without a CSP nonce (JSON, not HTML).
    return NextResponse.next();
  }

  // Authenticated /app HTML pages.
  return pageResponse(request, nonce, csp);
}

function unauthenticated(request: NextRequest, isApi: boolean, pathname: string) {
  if (isApi) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const login = new URL("/login", request.url);
  login.searchParams.set("next", pathname);
  return NextResponse.redirect(login);
}

export const config = {
  // Cover marketing + app + API so public pages are rate-limited too.
  // Skip Next static/image optimizers and common static file extensions.
  matcher: [
    // Rate-limit HTML/API/manifests too — only skip hashed static assets & images.
    "/((?!_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp|ico)$).*)",
  ],
};
