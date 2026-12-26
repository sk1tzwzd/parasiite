/**
 * Contact harvesting for CONTACT hunts.
 *
 * Two sources, labeled per lead:
 *  - SCRAPED: public contact info (mailto:, wa.me, tel:, Instagram/TikTok
 *    profiles) crawled from the org's own pages. Safe for cold outreach.
 *  - EXTRACTED: customer rows (emails/phones with optional names) parsed from
 *    an armed SQLi exploit's dumped evidence. Carries an evidence trail.
 *
 * Fetches are SSRF-guarded and capped; nothing here mutates the target.
 */

import { prisma } from "../db";
import { assertPublicUrl } from "../scanners/ssrf";

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const REQUEST_TIMEOUT_MS = 12_000;
const MAX_PAGES = 8;
const MAX_PAGE_CHARS = 200_000;
const MAX_LEADS_PER_ORG = 60;

/** Likely contact-bearing paths relative to the org root. */
const CONTACT_PATHS = [
  "/",
  "/contact",
  "/contact-us",
  "/contactus",
  "/about",
  "/about-us",
  "/en/contact",
  "/ar/contact",
];

export type ContactType = "EMAIL" | "WHATSAPP" | "INSTAGRAM" | "TIKTOK" | "PHONE";

type Found = { contactType: ContactType; value: string; personName?: string };

const EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi;
const GENERIC_EMAILS = /^(no-?reply|donotreply|noreply|postmaster|webmaster|abuse|root)@/i;
/** Placeholder/example emails that appear in page templates, never real contacts. */
const PLACEHOLDER_EMAILS = /^(you@|your[_-]?(email|name)@|name@|user@|email@|example@|test@|info@example|foo@|bar@)/i;

async function fetchPage(url: string): Promise<string | null> {
  try {
    const u = await assertPublicUrl(url);
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const res = await fetch(u, {
        signal: controller.signal,
        redirect: "follow",
        headers: { "User-Agent": UA, Accept: "text/html,application/xhtml+xml,*/*;q=0.8" },
      });
      return (await res.text().catch(() => "")).slice(0, MAX_PAGE_CHARS);
    } finally {
      clearTimeout(t);
    }
  } catch {
    return null;
  }
}

function cleanEmail(raw: string): string {
  const email = raw
    .trim()
    .toLowerCase()
    .replace(/^(?:u003[ce]|&gt;|&lt;|>|<)+/i, "")
    .replace(/^[a-z0-9._%+-]*?:/i, "")
    .replace(/[\\'"<>).,;:]+$/g, "");
  // Image/font filenames like "sprite@3x.png" are matched by the email regex.
  if (/\.(?:png|jpe?g|gif|webp|svg|ico|js|css|map|woff2?|ttf)$/i.test(email)) return "";
  return email;
}

/** Decode JSON \u003c/\u003e escapes and HTML entities that cling to extracted values. */
function normalizeExtractedRow(row: string): string {
  return row
    .replace(/\\u003[ce]/gi, " ")
    .replace(/&(?:gt|lt);/gi, " ");
}

/** Reject epoch-millisecond timestamps and other numeric junk picked up as phones. */
function isLikelyPhoneNumber(raw: string): boolean {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 9 || digits.length > 15) return false;
  if (digits.length === 13 && /^1[6-9]/.test(digits)) return false;
  return true;
}

/** Decode common HTML entities so entity-obfuscated emails still match. */
function decodeEntities(s: string): string {
  return s
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCharCode(Number(dec)))
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;|&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">");
}

/** Extract contacts from a page body (HTML or plain text). */
function extractFromBody(rawBody: string): Found[] {
  const body = decodeEntities(rawBody);
  const out: Found[] = [];
  const seen = new Set<string>();
  const push = (f: Found) => {
    const key = `${f.contactType}:${f.value}`;
    if (!f.value || seen.has(key)) return;
    seen.add(key);
    out.push(f);
  };

  // mailto: links (may carry a person name in surrounding text)
  for (const m of body.matchAll(/mailto:([^"'?>\s]+@[^"'?>\s]+)/gi)) {
    const email = cleanEmail(m[1]!);
    if (email && !GENERIC_EMAILS.test(email) && !PLACEHOLDER_EMAILS.test(email)) {
      push({ contactType: "EMAIL", value: email });
    }
  }
  // Plain emails (also covers Arabic pages, JSON blobs, footers)
  for (const m of body.matchAll(EMAIL_RE)) {
    const email = cleanEmail(m[0]);
    if (email && !GENERIC_EMAILS.test(email) && !PLACEHOLDER_EMAILS.test(email)) {
      push({ contactType: "EMAIL", value: email });
    }
  }
  // WhatsApp: wa.me/<digits> or api.whatsapp.com/send?phone=<digits>
  for (const m of body.matchAll(/(?:wa\.me|api\.whatsapp\.com\/send\?phone=|api\.whatsapp\.com\/send1\?phone=)[+/]?(\+?\d{8,15})/gi)) {
    const phone = m[1]!.replace(/\+/g, "");
    if (phone.length >= 8) push({ contactType: "WHATSAPP", value: `+${phone}` });
  }
  // Phone: tel: links
  for (const m of body.matchAll(/tel:([+\d][\d\s()-]{6,20})/gi)) {
    const phone = m[1]!.replace(/[^\d+]/g, "");
    if (phone.replace(/\+/g, "").length >= 8) push({ contactType: "PHONE", value: phone });
  }
  // Instagram / TikTok profiles
  for (const m of body.matchAll(/instagram\.com\/([A-Za-z0-9._]{2,30})/gi)) {
    const handle = m[1]!.toLowerCase();
    if (!["p", "reel", "explore", "accounts", "stories"].includes(handle)) {
      push({ contactType: "INSTAGRAM", value: `https://instagram.com/${handle}` });
    }
  }
  for (const m of body.matchAll(/tiktok\.com\/@([A-Za-z0-9._]{2,30})/gi)) {
    push({ contactType: "TIKTOK", value: `https://tiktok.com/@${m[1]}` });
  }
  return out;
}

/** Discover contact-bearing links from the homepage (contact/about/booking pages). */
function discoverPaths(homeBody: string): string[] {
  const paths = new Set<string>(["/"]);
  for (const m of homeBody.matchAll(/href=["']([^"'#]{1,120})["']/gi)) {
    const href = m[1]!.toLowerCase();
    if (/^(mailto|tel|wa\.me|api\.whatsapp)/.test(href)) continue;
    if (/(contact|about|booking|book-|appointment|تواصل|حجز)/.test(href)) {
      // Keep same-origin relative/absolute hrefs only.
      if (href.startsWith("/")) {
        paths.add(href.split("?")[0]!);
      } else if (href.startsWith("http")) {
        try {
          const u = new URL(m[1]!);
          if (u.pathname !== "/" && !/twitter|facebook|linkedin|google|apple/i.test(u.hostname)) {
            paths.add(u.pathname + u.search);
          }
        } catch {
          /* ignore */
        }
      }
    }
  }
  return [...paths].slice(0, MAX_PAGES);
}

/**
 * Scrape an org's public contact info. Creates ContactLead rows with
 * source=SCRAPED. Returns the number of leads stored (deduped globally per
 * user via the unique index — duplicates are skipped).
 */
export async function scrapeContacts(opts: {
  userId: string;
  huntId: string;
  hostname: string;
  niche: string;
}): Promise<number> {
  const root = `https://${opts.hostname}`;
  const home = await fetchPage(`${root}/`);
  if (!home) return 0;

  const title = home.match(/<title[^>]*>([^<]{1,200})<\/title>/i)?.[1]?.trim() || opts.hostname;
  const orgName = title.replace(/\s+/g, " ").slice(0, 120) || opts.hostname;

  const paths = [...new Set([...discoverPaths(home), ...CONTACT_PATHS])].slice(0, MAX_PAGES);
  const found = new Map<string, Found>();
  for (const path of paths) {
    if (found.size >= MAX_LEADS_PER_ORG) break;
    const body = await fetchPage(`${root}${path}`);
    if (!body) continue;
    for (const f of extractFromBody(body)) {
      if (found.size >= MAX_LEADS_PER_ORG) break;
      if (!found.has(`${f.contactType}:${f.value}`)) {
        found.set(`${f.contactType}:${f.value}`, f);
      }
    }
  }
  if (!found.size) return 0;

  let stored = 0;
  for (const f of found.values()) {
    const r = await prisma.contactLead
      .create({
        data: {
          userId: opts.userId,
          huntId: opts.huntId,
          orgName,
          orgUrl: `${root}/`,
          niche: opts.niche,
          contactType: f.contactType,
          value: f.value,
          personName: f.personName ?? null,
          source: "SCRAPED",
          evidence: `scraped from https://${opts.hostname}`,
        },
      })
      .catch(() => null); // unique violation = already have it
    if (r) stored++;
  }
  return stored;
}

/**
 * Harvest customer emails/phones from an armed exploit's evidence dump.
 * Stores ContactLead rows with source=EXTRACTED; evidence = exploit run id.
 */
export async function harvestExtractedContacts(opts: {
  userId: string;
  huntId: string;
  orgName: string;
  orgUrl: string;
  niche: string;
  evidence: string;
  /** Exploit run id when the evidence came from an armed exploit. */
  exploitRunId?: string;
  /** Free-form provenance instead of an exploit run (e.g. a dorked file URL). */
  evidenceNote?: string;
}): Promise<number> {
  const provenance = opts.exploitRunId ? `exploit run ${opts.exploitRunId}` : opts.evidenceNote ?? "dorked data file";
  // SQLMap dumps are pipe-delimited; CSV/TSV dumps use commas/tabs/semicolons.
  const splitCells = (row: string) => row.split(/[|,;\t]/).map((c) => c.trim());
  // SQLMap dumps come back as pipe-delimited table rows. Extract emails first,
  // then try to associate a name from adjacent cells when it looks like a name.
  const rows = opts.evidence.split(/\r?\n/);
  let stored = 0;

  for (const rawRow of rows) {
    const row = normalizeExtractedRow(rawRow);
    const emails = row.match(EMAIL_RE) ?? [];
    for (const rawEmail of emails) {
      const email = cleanEmail(rawEmail);
      if (!email || GENERIC_EMAILS.test(email) || /sentry\.io|wixpress\.com|example\.(com|org)|sqlmap|test@/i.test(email)) continue;
      // Try the cell before/after the email for a person name (letters+spaces,
      // not another email/number/URL).
      const cells = splitCells(row);
      const idx = cells.findIndex((c) => c.toLowerCase().includes(email));
      let personName: string | undefined;
      for (const off of [-1, 1]) {
        const c = cells[idx + off];
        if (c && /^[A-Za-z\u0600-\u06FF][A-Za-z\u0600-\u06FF '.-]{2,40}$/.test(c)) {
          personName = c;
          break;
        }
      }
      const phones = row.match(/\+?\d[\d\s()-]{7,18}/g) ?? [];
      const phone = phones.find((p) => isLikelyPhoneNumber(p))?.replace(/[^\d+]/g, "");
      const dup = await prisma.contactLead
        .findFirst({ where: { huntId: opts.huntId, value: email }, select: { id: true } })
        .catch(() => null);
      if (dup) continue;
      const r = await prisma.contactLead
        .create({
          data: {
            userId: opts.userId,
            huntId: opts.huntId,
            orgName: opts.orgName,
            orgUrl: opts.orgUrl,
            niche: opts.niche,
            contactType: "EMAIL",
            value: email,
            personName: personName ?? null,
            source: "EXTRACTED",
            evidence: `${provenance}${phone ? ` (phone ${phone})` : ""}`,
          },
        })
        .catch(() => null);
      if (r) stored++;
    }
    // Standalone phone columns in customer dumps (no email on the row).
    if (!emails.length) {
      const cells = splitCells(row);
      const phoneCell = cells.find((c) => /^\+?\d{9,15}$/.test(c) && isLikelyPhoneNumber(c));
      if (phoneCell) {
        const r = await prisma.contactLead
          .create({
            data: {
              userId: opts.userId,
              huntId: opts.huntId,
              orgName: opts.orgName,
              orgUrl: opts.orgUrl,
              niche: opts.niche,
              contactType: "PHONE",
              value: phoneCell.startsWith("+") ? phoneCell : `+${phoneCell}`,
              source: "EXTRACTED",
              evidence: provenance,
            },
          })
          .catch(() => null);
        if (r) stored++;
      }
    }
    if (stored >= 200) break; // match the SQLMap dump cap
  }
  return stored;
}
