import type { AnalysisResult } from "../types";
import { formatWhoisBlock, lookupDomainWhois, whoisHasUsefulData, type WhoisInfo } from "./rdap";

const MAX_BODY = 80_000;
const CONTACT_PATHS = [
  "/.well-known/security.txt",
  "/security.txt",
  "/contact",
  "/contact-us",
  "/contactus",
  "/about",
  "/about-us",
  "/support",
  "/security",
  "/vulnerability-disclosure",
  "/responsible-disclosure",
  "/.well-known/security",
];

const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const MAILTO_RE = /mailto:([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/gi;
const TEL_RE = /tel:(\+?[\d()\-\s.]{7,20})/gi;

const NOISE_EMAIL = /^(noreply|no-reply|donotreply|do-not-reply|mailer-daemon|postmaster)@/i;
const ASSET_EMAIL = /\.(png|jpe?g|gif|webp|svg|css|js|woff2?|map)$/i;

export type ContactDiscovery = {
  emails: string[];
  phones: string[];
  securityTxt: {
    url: string | null;
    contacts: string[];
    policy: string | null;
    acknowledgments: string | null;
    preferredLanguages: string | null;
    expires: string | null;
    rawSnippet: string | null;
  };
  pagesChecked: string[];
  contactPageUrls: string[];
  whois: WhoisInfo | null;
};

function uniq(items: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    const key = item.trim().toLowerCase();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push(item.trim());
  }
  return out;
}

function cleanEmail(raw: string): string | null {
  const email = raw.trim().toLowerCase().replace(/^mailto:/i, "");
  if (!email.includes("@") || email.length > 120) return null;
  if (NOISE_EMAIL.test(email) || ASSET_EMAIL.test(email)) return null;
  if (email.endsWith(".png") || email.endsWith(".jpg")) return null;
  // Avoid matching things like user@2x in paths
  if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email)) return null;
  return email;
}

function extractEmails(text: string): string[] {
  const found: string[] = [];
  for (const m of text.matchAll(MAILTO_RE)) {
    const e = cleanEmail(m[1] || "");
    if (e) found.push(e);
  }
  for (const m of text.matchAll(EMAIL_RE)) {
    const e = cleanEmail(m[0] || "");
    if (e) found.push(e);
  }
  return uniq(found);
}

function extractPhones(text: string): string[] {
  const found: string[] = [];
  for (const m of text.matchAll(TEL_RE)) {
    const p = (m[1] || "").replace(/\s+/g, " ").trim();
    if (p.replace(/\D/g, "").length >= 7) found.push(p);
  }
  return uniq(found);
}

function parseSecurityTxt(body: string, url: string) {
  const contacts: string[] = [];
  let policy: string | null = null;
  let acknowledgments: string | null = null;
  let preferredLanguages: string | null = null;
  let expires: string | null = null;

  for (const line of body.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const idx = trimmed.indexOf(":");
    if (idx < 0) continue;
    const key = trimmed.slice(0, idx).trim().toLowerCase();
    const value = trimmed.slice(idx + 1).trim();
    if (!value) continue;
    if (key === "contact") contacts.push(value);
    else if (key === "policy" && !policy) policy = value;
    else if (key === "acknowledgments" && !acknowledgments) acknowledgments = value;
    else if (key === "preferred-languages" && !preferredLanguages) preferredLanguages = value;
    else if (key === "expires" && !expires) expires = value;
  }

  return {
    url,
    contacts: uniq(contacts),
    policy,
    acknowledgments,
    preferredLanguages,
    expires,
    rawSnippet: body.slice(0, 1500),
  };
}

function discoverContactLinks(origin: URL, html: string): string[] {
  const urls: string[] = [];
  const hrefRe = /href=["']([^"']+)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = hrefRe.exec(html)) && urls.length < 12) {
    const href = m[1];
    if (!href || href.startsWith("#") || href.startsWith("mailto:") || href.startsWith("tel:") || href.startsWith("javascript:")) {
      continue;
    }
    if (!/contact|about|support|security|disclosure|vulnerability|report.?a.?bug/i.test(href)) {
      continue;
    }
    try {
      const abs = new URL(href, origin);
      if (abs.origin !== origin.origin) continue;
      urls.push(abs.toString());
    } catch {
      /* ignore */
    }
  }
  return uniq(urls);
}

async function fetchPage(url: string): Promise<{ status: number; body: string } | null> {
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), 10_000);
  try {
    const res = await fetch(url, {
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": "PARASIITE-Scanner/1.0 (+authorized security scan)" },
    });
    // Only keep same-origin final responses for contact harvesting
    const final = new URL(res.url);
    const started = new URL(url);
    if (final.origin !== started.origin) return null;
    if (res.status >= 400) return null;
    const body = (await res.text()).slice(0, MAX_BODY);
    return { status: res.status, body };
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

/**
 * Harvest disclosure / contact channels from a website during an authorized scan.
 * Same-origin: security.txt, contact paths, mailto/tel. Plus public RDAP/WHOIS for the domain.
 */
export async function discoverWebsiteContacts(
  origin: URL,
  seedHtml: string
): Promise<ContactDiscovery> {
  const emails = extractEmails(seedHtml);
  const phones = extractPhones(seedHtml);
  const pagesChecked: string[] = [origin.toString()];
  const contactPageUrls: string[] = [];

  let securityTxt: ContactDiscovery["securityTxt"] = {
    url: null,
    contacts: [],
    policy: null,
    acknowledgments: null,
    preferredLanguages: null,
    expires: null,
    rawSnippet: null,
  };

  // Run WHOIS/RDAP in parallel with page harvesting
  const whoisPromise = lookupDomainWhois(origin.hostname);

  const candidatePaths = [
    ...CONTACT_PATHS.map((p) => new URL(p, origin).toString()),
    ...discoverContactLinks(origin, seedHtml),
  ];
  const uniqueCandidates = uniq(candidatePaths).slice(0, 10);

  for (const pageUrl of uniqueCandidates) {
    pagesChecked.push(pageUrl);
    const page = await fetchPage(pageUrl);
    if (!page) continue;

    const path = new URL(pageUrl).pathname.toLowerCase();
    if (path.endsWith("security.txt") || path.includes("/.well-known/security")) {
      const parsed = parseSecurityTxt(page.body, pageUrl);
      if (parsed.contacts.length || parsed.policy || parsed.rawSnippet) {
        securityTxt = parsed;
        for (const c of parsed.contacts) {
          if (c.toLowerCase().startsWith("mailto:")) {
            const e = cleanEmail(c);
            if (e) emails.push(e);
          } else {
            const matched = c.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
            const e = matched ? cleanEmail(matched[0]) : null;
            if (e) emails.push(e);
          }
        }
      }
      continue;
    }

    contactPageUrls.push(pageUrl);
    emails.push(...extractEmails(page.body));
    phones.push(...extractPhones(page.body));
  }

  const whois = await whoisPromise;
  if (whois) {
    emails.push(...whois.emails, ...whois.abuseEmails);
  }

  return {
    emails: uniq(emails).slice(0, 25),
    phones: uniq(phones).slice(0, 10),
    securityTxt,
    pagesChecked: uniq(pagesChecked).slice(0, 20),
    contactPageUrls: uniq(contactPageUrls).slice(0, 8),
    whois,
  };
}

export function formatContactEvidence(c: ContactDiscovery): string {
  const lines: string[] = [];
  if (c.emails.length) lines.push(`Emails:\n${c.emails.map((e) => `  - ${e}`).join("\n")}`);
  if (c.phones.length) lines.push(`Phones:\n${c.phones.map((p) => `  - ${p}`).join("\n")}`);
  if (c.whois && whoisHasUsefulData(c.whois)) {
    lines.push(formatWhoisBlock(c.whois));
  } else if (c.whois?.rawNote) {
    lines.push(`WHOIS/RDAP: ${c.whois.rawNote}`);
  }
  if (c.securityTxt.url) {
    lines.push(`security.txt: ${c.securityTxt.url}`);
    if (c.securityTxt.contacts.length) {
      lines.push(`security.txt Contact:\n${c.securityTxt.contacts.map((x) => `  - ${x}`).join("\n")}`);
    }
    if (c.securityTxt.policy) lines.push(`Policy: ${c.securityTxt.policy}`);
    if (c.securityTxt.acknowledgments) lines.push(`Acknowledgments: ${c.securityTxt.acknowledgments}`);
    if (c.securityTxt.preferredLanguages) lines.push(`Preferred-Languages: ${c.securityTxt.preferredLanguages}`);
    if (c.securityTxt.expires) lines.push(`Expires: ${c.securityTxt.expires}`);
  }
  if (c.contactPageUrls.length) {
    lines.push(`Contact / about pages:\n${c.contactPageUrls.map((u) => `  - ${u}`).join("\n")}`);
  }
  lines.push(`Pages checked:\n${c.pagesChecked.map((u) => `  - ${u}`).join("\n")}`);
  return lines.join("\n\n") || "No contact channels discovered.";
}

export function hasUsefulContacts(c: ContactDiscovery): boolean {
  return !!(
    c.emails.length ||
    c.phones.length ||
    c.securityTxt.contacts.length ||
    c.securityTxt.policy ||
    c.contactPageUrls.length ||
    whoisHasUsefulData(c.whois)
  );
}

export function contactFinding(c: ContactDiscovery): AnalysisResult["findings"][number] {
  const channels: string[] = [];
  if (c.emails.length) channels.push(`${c.emails.length} email(s)`);
  if (c.phones.length) channels.push(`${c.phones.length} phone(s)`);
  if (c.securityTxt.contacts.length) channels.push("security.txt Contact");
  if (c.contactPageUrls.length) channels.push(`${c.contactPageUrls.length} contact/about page(s)`);
  if (whoisHasUsefulData(c.whois)) channels.push("WHOIS/RDAP");

  return {
    title: "Contact / disclosure channels discovered",
    severity: "INFO",
    category: "Contact Information",
    description: `Authorized scan harvested owner/security contact channels (${channels.join(", ") || "partial"}). Includes public website contacts and domain registration (RDAP/WHOIS) data when available. Use for coordinated disclosure — do not spam or social-engineer. Registrant fields are often privacy-redacted.`,
    evidence: formatContactEvidence(c).slice(0, 4000),
    remediation:
      "Prefer security.txt Contact / published vulnerability disclosure policy when present. Fall back to registrar abuse contacts from WHOIS/RDAP if the site has no disclosure channel. Include clear reproduction steps and never demand payment for a disclosure.",
    references: [
      "https://securitytxt.org/",
      "https://about.rdap.org/",
      "https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html",
    ],
  };
}
