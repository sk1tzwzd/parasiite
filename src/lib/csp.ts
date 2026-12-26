/**
 * Content-Security-Policy builder shared between the proxy (which mints a fresh
 * per-request nonce and sets the response header) and server components (which
 * read the nonce back via the `x-nonce` request header to tag their own inline
 * <script> tags — GA + JSON-LD).
 *
 * script-src uses 'nonce-…' + 'strict-dynamic' so we can drop 'unsafe-inline'
 * and 'unsafe-eval' entirely in production (React/Next do not eval in prod).
 * style-src keeps 'unsafe-inline' because component libraries (recharts, etc.)
 * set inline style *attributes* that cannot practically be nonce-tagged; style
 * injection is a far lower risk than script injection.
 */

export const NONCE_HEADER = "x-nonce";

export function generateNonce(): string {
  return Buffer.from(crypto.randomUUID()).toString("base64");
}

export function buildCsp(nonce: string, isDev: boolean): string {
  const scriptSrc = [
    "'self'",
    `'nonce-${nonce}'`,
    "'strict-dynamic'",
    // Fallback for browsers that ignore 'strict-dynamic'; modern browsers ignore
    // these host allowlists once 'strict-dynamic' is present.
    "https://www.googletagmanager.com",
    // React uses eval() only in development for richer error overlays.
    isDev ? "'unsafe-eval'" : "",
  ]
    .filter(Boolean)
    .join(" ");

  return [
    "default-src 'self'",
    "base-uri 'self'",
    "form-action 'self' https://checkout.stripe.com",
    "frame-ancestors 'none'",
    "frame-src 'none'",
    "object-src 'none'",
    "img-src 'self' data: blob: https://www.googletagmanager.com https://*.google-analytics.com",
    "font-src 'self' data:",
    "manifest-src 'self'",
    "worker-src 'self' blob:",
    `script-src ${scriptSrc}`,
    "style-src 'self' 'unsafe-inline'",
    "connect-src 'self' https://www.googletagmanager.com https://*.google-analytics.com https://*.analytics.google.com",
    "upgrade-insecure-requests",
  ].join("; ");
}
