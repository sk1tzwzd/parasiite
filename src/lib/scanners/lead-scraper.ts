/**
 * Lead / contact scraper for authorized funnels and offer pages.
 *
 * Extracts PUBLIC contact + lead-capture surface from one or more pages:
 *  - email addresses (mailto: links + visible text), de-duplicated
 *  - lead-capture <form> elements (flagged when they carry an email field)
 *  - signup / opt-in / "get started" links
 *  - tel: phone numbers
 *
 * This is read-only public-data harvesting: it fetches the page you point it at,
 * parses what is already rendered, and never submits a form or writes anything.
 * SSRF-guarded, bounded, and politely paced when rate limiting is on.
 */

import { assertPublicUrl } from "./ssrf";
import { createNetContext, pace, withNet, closeNetContext, type NetContext, type NetOptions } from "./net-options";

const TIMEOUT_MS = 20_000;
const MAX_BODY_CHARS = 800_000;
const MAX_URLS = 50;

/** Generic email shape; callers still filter obvious false positives. */
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g;
/** Non-global twin used for validation so matchAll iteration is never disturbed. */
const EMAIL_VALIDATE_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;

/** File/image/asset extensions that look like emails but are not. */
const EMAIL_FALSE_POSITIVE_RE = /\.(png|jpe?g|gif|webp|svg|css|js|json|xml|ico|woff2?|ttf|eot|map)$/i;

/** Normalise a candidate email: lowercase, trim, drop trailing punctuation. */
function cleanEmail(raw: string): string | null {
  let e = raw.trim().toLowerCase();
  e = e.replace(/[.,;:)\]}'">]+$/g, "");
  if (!e || e.length > 254) return null;
  if (!EMAIL_VALIDATE_RE.test(e)) return null;
  if (EMAIL_FALSE_POSITIVE_RE.test(e)) return null;
  // Require a plausible domain (has a dot, not a version tag like @types).
  const domain = e.split("@")[1] ?? "";
  if (!domain.includes(".")) return null;
  return e;
}

/**
 * A plausible phone number: 7-15 digits total, AND either it carries separators
 * (spaces/dots/dashes/parens) or it is a plain 10/11-digit number (NANP shape).
 * This rejects long bare digit runs (element IDs, timestamps, pixel IDs) that
 * would otherwise match on VSL pages.
 */
function looksLikePhone(s: string): boolean {
  const digits = s.replace(/\D/g, "");
  if (digits.length < 7 || digits.length > 15) return false;
  if (/[\s.\-()]/.test(s)) return true;
  return digits.length === 10 || digits.length === 11;
}

export type LeadForm = {
  action: string;
  method: string;
  hasEmailField: boolean;
  hasNameField: boolean;
};

export type LeadScrapeResult = {
  url: string;
  finalUrl: string;
  status: number;
  emails: string[];
  forms: LeadForm[];
  signupLinks: string[];
  phones: string[];
  error?: string;
};

export type LeadScrapeOutput = {
  results: LeadScrapeResult[];
  uniqueEmails: string[];
  totalEmails: number;
  totalForms: number;
  scannedAt: string;
  note: string;
};

const SIGNUP_LINK_RE = /signup|sign-up|subscribe|subscrib|opt-?in|register|registration|join|get-?started|start-?now|free-?trial|lead|contact|waitlist|newsletter/i;

async function fetchPage(url: URL, ctx: NetContext): Promise<{ status: number; finalUrl: string; html: string }> {
  const res = await fetch(
    url.toString(),
    withNet(ctx, {
      headers: {
        "User-Agent": "PARASIITE-LeadScraper/1.0 (+authorized public-data harvest)",
        Accept: "text/html,application/xhtml+xml",
      },
      redirect: "follow",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    })
  );
  const html = (await res.text()).slice(0, MAX_BODY_CHARS);
  return { status: res.status, finalUrl: res.url, html };
}

/**
 * Scrape lead/contact surface from the given URLs. Each URL is fetched once
 * (no crawling) and parsed for public emails, forms, signup links and phones.
 */
export async function scrapeLeads(rawUrls: string[], opts?: NetOptions): Promise<LeadScrapeOutput> {
  const urls = rawUrls.map((u) => u.trim()).filter(Boolean).slice(0, MAX_URLS);
  if (urls.length === 0) throw new Error("Provide at least one URL.");

  const ctx = createNetContext(opts);
  const results: LeadScrapeResult[] = [];
  const uniqueEmails = new Set<string>();

  try {
    for (const raw of urls) {
      await pace(ctx);
      try {
        const url = await assertPublicUrl(raw);
        const { status, finalUrl, html } = await fetchPage(url, ctx);

        const emails = new Set<string>();
        for (const m of html.matchAll(/mailto:([^"'\s<>?]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/gi)) {
          const e = cleanEmail(m[1]!);
          if (e) emails.add(e);
        }
        for (const m of html.matchAll(EMAIL_RE)) {
          const e = cleanEmail(m[0]);
          if (e) emails.add(e);
        }
        for (const e of emails) uniqueEmails.add(e);

        const forms: LeadForm[] = [];
        for (const fm of html.matchAll(/<form\b[^>]*>[\s\S]*?<\/form>/gi)) {
          const block = fm[0];
          const openTag = block.slice(0, block.indexOf(">") + 1);
          const action = openTag.match(/\baction\s*=\s*["']?([^"'\s>]+)["']?/i)?.[1] ?? "";
          const method = (openTag.match(/\bmethod\s*=\s*["']?([^"'\s>]+)["']?/i)?.[1] ?? "get").toLowerCase();
          const hasEmailField = /\btype\s*=\s*["']?email/i.test(block) || /\bname\s*=\s*["']?[^"']*email/i.test(block);
          const hasNameField = /\bname\s*=\s*["']?[^"']*(name|first|last|fname|lname)/i.test(block);
          forms.push({ action, method, hasEmailField, hasNameField });
        }

        const signupLinks = new Set<string>();
        for (const m of html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']/gi)) {
          const href = m[1]!;
          if (SIGNUP_LINK_RE.test(href)) signupLinks.add(href.slice(0, 300));
        }

        const phones = new Set<string>();
        for (const m of html.matchAll(/tel:\s*([+\d][\d\s\-().]{5,24})/gi)) {
          const p = m[1]!.trim();
          if (p && looksLikePhone(p)) phones.add(p.slice(0, 30));
        }
        for (const m of html.matchAll(/\b(\+?\d{1,3}[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4})\b/g)) {
          const p = m[1]!.trim();
          if (looksLikePhone(p)) phones.add(p.slice(0, 30));
        }

        results.push({
          url: raw,
          finalUrl,
          status,
          emails: [...emails].sort(),
          forms,
          signupLinks: [...signupLinks].sort(),
          phones: [...phones].sort(),
        });
      } catch (e) {
        results.push({
          url: raw,
          finalUrl: raw,
          status: 0,
          emails: [],
          forms: [],
          signupLinks: [],
          phones: [],
          error: e instanceof Error ? e.message : "Fetch failed.",
        });
      }
    }
  } finally {
    await closeNetContext(ctx);
  }

  const totalForms = results.reduce((n, r) => n + r.forms.length, 0);
  return {
    results,
    uniqueEmails: [...uniqueEmails].sort(),
    totalEmails: uniqueEmails.size,
    totalForms,
    scannedAt: new Date().toISOString(),
    note:
      "Public contact + lead-capture surface only. Emails are addresses rendered on the page (support/sales/contact), not a harvested customer database. Forms are reported, never submitted. Confirm you are authorized to test each target.",
  };
}
