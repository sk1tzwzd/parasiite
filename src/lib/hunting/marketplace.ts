/**
 * Marketplace vendor harvesting (public, unauthenticated).
 *
 * The product-library listing exposes seller profiles, not buyers. Buyer data
 * lives behind each seller's own dashboard and cannot be scraped from here.
 * This module collects what is actually public: vendor names, profile URLs
 * and (via dorking) their own sites for follow-up hunts.
 */

import { prisma } from "../db";
import { assertPublicUrl } from "../scanners/ssrf";
import { dork } from "./dork";

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const ORIGIN = "https://www.jvzoo.com";
const REQUEST_TIMEOUT_MS = 15_000;
const MAX_PAGES_PER_CATEGORY = 3;
const MAX_VENDORS_PER_CATEGORY = 40;

export type Vendor = { sellerId: string; name: string; profileUrl: string; website?: string };

async function fetchText(url: string): Promise<string | null> {
  try {
    const safe = await assertPublicUrl(url);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const res = await fetch(safe, {
        signal: controller.signal,
        redirect: "follow",
        headers: { "User-Agent": UA, Accept: "text/html,application/xhtml+xml", "Accept-Language": "en-US,en;q=0.9" },
      });
      // Cloudflare challenges are not data.
      if (res.status >= 400) return null;
      return (await res.text().catch(() => "")).slice(0, 300_000);
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return null;
  }
}

function stripTags(html: string): string {
  return html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
}

/** Vendor links embedded in a listing page. */
function parseVendors(html: string): Vendor[] {
  const out: Vendor[] = [];
  const seen = new Set<string>();
  const re = /\/sellers\/user\/(\d+)[^>]*>([^<]+)<\/a>/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html))) {
    const sellerId = m[1]!;
    if (seen.has(sellerId)) continue;
    seen.add(sellerId);
    const name = stripTags(m[2] ?? "").trim();
    if (!name) continue;
    out.push({ sellerId, name, profileUrl: `${ORIGIN}/sellers/user/${sellerId}` });
  }
  return out;
}

/** Category ids exposed on the marketplace index. */
export async function listCategories(): Promise<Array<{ id: number; label: string }>> {
  const body = await fetchText(`${ORIGIN}/products`);
  if (!body) return [];
  const out: Array<{ id: number; label: string }> = [];
  const seen = new Set<number>();
  for (const m of body.matchAll(/\/productlibrary\/listings\?category=(\d+)/g)) {
    const id = Number(m[1]);
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({ id, label: `category ${id}` });
  }
  return out;
}

/** Harvest vendor links from one category. Bounded by pages and vendor cap. */
export async function harvestCategory(category: number): Promise<Vendor[]> {
  const out: Vendor[] = [];
  const seen = new Set<string>();
  for (let page = 0; page < MAX_PAGES_PER_CATEGORY; page++) {
    const start = page * 10;
    const body = await fetchText(`${ORIGIN}/productlibrary/listings?category=${category}&start=${start}`);
    if (!body) break;
    const vendors = parseVendors(body);
    if (!vendors.length) break;
    for (const v of vendors) {
      if (seen.has(v.sellerId)) continue;
      seen.add(v.sellerId);
      out.push(v);
      if (out.length >= MAX_VENDORS_PER_CATEGORY) return out;
    }
    // Fewer than a full page means the category is exhausted.
    if (vendors.length < 10) break;
  }
  return out;
}

/**
 * Find a vendor's own domain without touching their profile (Cloudflare).
 * Uses the vendor name as a quoted search term and drops marketplaces/socials.
 */
async function findVendorWebsite(name: string): Promise<string | undefined> {
  const hits = await dork(`"${name}"`, "DISCOVERY", { limit: 8 }).catch(() => []);
  const BLOCK =
    /(jvzoo\.com|facebook\.com|instagram\.com|youtube\.com|twitter\.com|x\.com|linkedin\.com|pinterest\.com|reddit\.com|wikipedia\.org|tiktok\.com|trustpilot\.com|google\.|outlook\.|microsoft\.com|office\.com|apple\.com|aftonbladet\.se|dn\.se|di\.se|svt\.se|expressen\.se|constitutionus\.com)$/;
  for (const h of hits) {
    if (BLOCK.test(h.hostname)) continue;
    return h.hostname;
  }
  return undefined;
}

/**
 * Record vendors as leads. Vendor site discovery is optional and opt-in per
 * category, because it costs one search query per vendor.
 */
export async function harvestVendors(
  userId: string,
  category: number,
  opts: { discoverSites?: boolean } = {}
): Promise<{ stored: number; vendors: Vendor[] }> {
  const vendors = await harvestCategory(category);
  let stored = 0;
  for (const v of vendors) {
    if (opts.discoverSites) {
      v.website = await findVendorWebsite(v.name).catch(() => undefined);
    }
    // Idempotent per (user, org, contact value) so re-harvesting is cheap.
    const exists = await prisma.contactLead
      .findFirst({ where: { userId, source: "SCRAPED", value: v.profileUrl }, select: { id: true } })
      .catch(() => null);
    if (exists) continue;
    const row = await prisma.contactLead
      .create({
        data: {
          userId,
          orgName: v.name,
          orgUrl: v.website ? `https://${v.website}/` : v.profileUrl,
          niche: `jvzoo|category:${category}`,
          contactType: v.website ? "WEBSITE" : "PROFILE",
          value: v.website ? `https://${v.website}/` : v.profileUrl,
          source: "SCRAPED",
        },
      })
      .catch(() => null);
    if (row) stored++;
  }
  return { stored, vendors };
}
