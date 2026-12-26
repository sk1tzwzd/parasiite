import { headers } from "next/headers";
import { NONCE_HEADER } from "@/lib/csp";
import { serializeJsonLd } from "@/lib/seo/json-ld";

/** Server-safe JSON-LD script for SEO structured data. */
export async function JsonLd({
  data,
}: {
  data: Record<string, unknown> | Record<string, unknown>[];
}) {
  // Tag with the per-request CSP nonce so the strict script-src policy allows it.
  const nonce = (await headers()).get(NONCE_HEADER) ?? undefined;
  return (
    <script
      type="application/ld+json"
      nonce={nonce}
      dangerouslySetInnerHTML={{ __html: serializeJsonLd(data) }}
    />
  );
}
