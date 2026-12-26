import Script from "next/script";
import { headers } from "next/headers";
import { NONCE_HEADER } from "@/lib/csp";

/**
 * Google tag (gtag.js). Renders only when NEXT_PUBLIC_GA_ID is set (e.g. "G-XXXXXXXXXX").
 * Kept out of the bundle entirely when unset so no analytics load in dev/self-host.
 * The per-request CSP nonce is threaded through so the inline init script is not
 * blocked by the strict script-src policy.
 */
export async function GoogleAnalytics() {
  const id = process.env.NEXT_PUBLIC_GA_ID?.trim();
  if (!id) return null;

  const nonce = (await headers()).get(NONCE_HEADER) ?? undefined;

  return (
    <>
      <Script
        src={`https://www.googletagmanager.com/gtag/js?id=${id}`}
        strategy="afterInteractive"
        nonce={nonce}
      />
      <Script id="ga-init" strategy="afterInteractive" nonce={nonce}>
        {`
          window.dataLayer = window.dataLayer || [];
          function gtag(){dataLayer.push(arguments);}
          gtag('js', new Date());
          gtag('config', '${id}');
        `}
      </Script>
    </>
  );
}
