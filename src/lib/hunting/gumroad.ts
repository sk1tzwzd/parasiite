/**
 * Gumroad discovery: JSON-LD `ItemList` harvest.
 *
 * Gumroad renders categories client-side but embeds products in JSON-LD, so no
 * browser is needed. Product cards expose name, URL, price and a vendor
 * subdomain. Buyer data is not public here either.
 */

import { prisma } from "../db";
import { fetchLeaf } from "./fetch-page";

export type Product = {
  name: string;
  url: string;
  vendor: string;
  price?: number;
  currency?: string;
};

function vendorFromUrl(url: string): string | null {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return host.endsWith(".gumroad.com") ? host : null;
  } catch {
    return null;
  }
}

/** Extract ItemList entries from JSON-LD scripts on a category page. */
function parseProducts(html: string): { products: Product[]; total: number } {
  const products: Product[] = [];
  let total = 0;
  const seen = new Set<string>();
  const SCRIPT_RE = /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/g;
  for (const m of html.matchAll(SCRIPT_RE)) {
    let doc: unknown;
    try {
      doc = JSON.parse(m[1] ?? "");
    } catch {
      continue;
    }
    const walk = (node: unknown) => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        node.forEach(walk);
        return;
      }
      const obj = node as Record<string, unknown>;
      if (obj["@type"] === "ItemList") {
        if (typeof obj.numberOfItems === "number") total = Math.max(total, obj.numberOfItems);
        const elements = obj.itemListElement;
        if (Array.isArray(elements)) {
          for (const e of elements) {
            const item = (e as { item?: unknown }).item;
            if (item && typeof item === "object") {
              const p = item as Record<string, unknown>;
              const url = typeof p.url === "string" ? p.url : "";
              const vendor = url ? vendorFromUrl(url) : null;
              if (!url || !vendor) continue;
              const name = typeof p.name === "string" ? p.name.trim() : "";
              if (!name || seen.has(url)) continue;
              seen.add(url);
              const offers = p.offers as { price?: number; priceCurrency?: string } | undefined;
              products.push({ name, url, vendor, price: offers?.price, currency: offers?.priceCurrency });
            }
          }
        }
      }
      // Some pages nest the ItemList under breadcrumbs/other nodes.
      for (const v of Object.values(obj)) if (v && typeof v === "object") walk(v);
    };
    walk(doc);
  }
  return { products, total };
}

export const GUMROAD_CATEGORIES = [
  "design/ui-and-web",
  "business-and-money",
  "fiction-books",
  "education",
  "audio",
  "films",
] as const;

const EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi;
const GENERIC = /^(no-?reply|donotreply|noreply|postmaster|webmaster|abuse|root|test@)/i;
/** Support-shaped local parts only; marketing noise is not a contact. */
const SUPPORT = /^(hello|hi|support|help|info|contact|sales|refund|refunds|billing|press|team|admin|care|service)/i;

function cleanEmail(raw: string): string {
  return raw.trim().toLowerCase().replace(/^u003e/, "").replace(/^[a-z0-9._%+-]*?:/i, "");
}

/** Public support addresses on a product page (no profile crawl needed). */
async function supportEmails(productUrl: string): Promise<string[]> {
  const body = await fetchLeaf(productUrl);
  if (!body) return [];
  const out = new Set<string>();
  for (const m of body.matchAll(EMAIL_RE)) {
    const email = cleanEmail(m[0]);
    if (!email || GENERIC.test(email) || !SUPPORT.test(email)) continue;
    if (email.endsWith("gumroad.com")) continue;
    out.add(email);
    if (out.size >= 3) break;
  }
  return [...out];
}

export async function harvestGumroadCategory(
  userId: string,
  category: string,
  pages: number,
  opts: { extractSupport?: boolean } = {}
): Promise<{ stored: number; products: Product[]; support: number }> {
  const all: Product[] = [];
  for (let page = 0; page < Math.min(pages, 3); page++) {
    const url = `https://app.gumroad.com/${category}${page ? `?from=${page * 45}` : ""}`;
    const body = await fetchLeaf(url);
    if (!body) break;
    const { products } = parseProducts(body);
    if (!products.length) break;
    for (const p of products) all.push(p);
  }

  let stored = 0;
  let support = 0;
  const byVendor = new Map<string, Product>();
  for (const p of all) if (!byVendor.has(p.vendor)) byVendor.set(p.vendor, p);
  let supportBudget = opts.extractSupport ? 10 : 0;
  for (const p of all) {
    const exists = await prisma.contactLead
      .findFirst({ where: { userId, source: "SCRAPED", value: p.url }, select: { id: true } })
      .catch(() => null);
    if (exists) continue;
    const row = await prisma.contactLead
      .create({
        data: {
          userId,
          orgName: p.vendor,
          orgUrl: p.url,
          niche: `gumroad|${category}`,
          contactType: "PRODUCT",
          value: p.url,
          personName: p.name,
          source: "SCRAPED",
        },
      })
      .catch(() => null);
    if (row) stored++;
  }

  if (supportBudget) {
    for (const [vendor, p] of byVendor) {
      if (supportBudget <= 0) break;
      const emails = await supportEmails(p.url).catch(() => []);
      supportBudget--;
      for (const email of emails) {
        const dup = await prisma.contactLead
          .findFirst({ where: { userId, source: "SCRAPED", value: email }, select: { id: true } })
          .catch(() => null);
        if (dup) continue;
        const row = await prisma.contactLead
          .create({
            data: {
              userId,
              orgName: vendor,
              orgUrl: p.url,
              niche: `gumroad|${category}`,
              contactType: "EMAIL",
              value: email,
              source: "SCRAPED",
            },
          })
          .catch(() => null);
        if (row) support++;
      }
    }
  }
  return { stored, products: all, support };
}
