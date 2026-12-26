/**
 * Domain registration data via RDAP (modern WHOIS replacement).
 * Public registry data only — many fields are privacy-redacted (GDPR).
 */

export type WhoisInfo = {
  domain: string;
  source: string | null;
  registrar: string | null;
  registrantName: string | null;
  registrantOrg: string | null;
  emails: string[];
  abuseEmails: string[];
  nameServers: string[];
  created: string | null;
  expires: string | null;
  status: string[];
  rawNote: string | null;
};

type RdapBootstrap = { services: Array<[string[], string[]]> };

let bootstrapCache: RdapBootstrap | null = null;
let bootstrapFetchedAt = 0;

const MULTI_PART_TLDS = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.nz",
  "co.jp",
  "com.br",
  "com.mx",
  "co.in",
  "com.sg",
  "com.hk",
  "co.za",
  "com.tr",
  "com.tw",
  "co.kr",
  "com.ar",
]);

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

/** Best-effort registrable domain (eTLD+1) without a full PSL. */
export function registrableDomain(hostname: string): string {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (!host || netIsIp(host)) return host;
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join(".");
  if (MULTI_PART_TLDS.has(last2) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return last2;
}

function netIsIp(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
}

async function loadBootstrap(): Promise<RdapBootstrap | null> {
  const now = Date.now();
  if (bootstrapCache && now - bootstrapFetchedAt < 24 * 60 * 60 * 1000) return bootstrapCache;
  try {
    const res = await fetch("https://data.iana.org/rdap/dns.json", {
      signal: AbortSignal.timeout(8000),
      headers: { Accept: "application/json", "User-Agent": "PARASIITE-Scanner/1.0" },
    });
    if (!res.ok) return bootstrapCache;
    bootstrapCache = (await res.json()) as RdapBootstrap;
    bootstrapFetchedAt = now;
    return bootstrapCache;
  } catch {
    return bootstrapCache;
  }
}

function rdapServersForDomain(domain: string, bootstrap: RdapBootstrap | null): string[] {
  const labels = domain.toLowerCase().split(".");
  const servers: string[] = [];
  if (bootstrap?.services) {
    // Longest TLD match first
    for (let n = labels.length; n >= 1; n--) {
      const tld = labels.slice(-n).join(".");
      for (const [tlds, urls] of bootstrap.services) {
        if (tlds.map((t) => t.toLowerCase()).includes(tld)) {
          for (const u of urls) servers.push(u.replace(/\/$/, ""));
        }
      }
      if (servers.length) break;
    }
  }
  // Fallbacks for common gTLDs
  const tld = labels[labels.length - 1];
  if (tld === "com" || tld === "net") {
    servers.push("https://rdap.verisign.com/" + tld + "/v1");
  }
  if (tld === "org") servers.push("https://rdap.publicinterestregistry.org/rdap");
  if (tld === "io") servers.push("https://rdap.nic.io");
  if (tld === "ai") servers.push("https://rdap.nic.ai");
  if (tld === "app" || tld === "dev" || tld === "page") {
    servers.push("https://rdap.nic.google");
  }
  return uniq(servers);
}

function vcardEmails(vcard: unknown): string[] {
  if (!Array.isArray(vcard)) return [];
  // vcardArray format: ["vcard", [ ["version",{},"text","4.0"], ["email",{},"text","a@b.com"], ... ]]
  const rows = Array.isArray(vcard[1]) ? vcard[1] : vcard;
  const emails: string[] = [];
  if (!Array.isArray(rows)) return emails;
  for (const row of rows) {
    if (!Array.isArray(row)) continue;
    const key = String(row[0] || "").toLowerCase();
    if (key === "email" && typeof row[3] === "string") emails.push(row[3]);
  }
  return emails;
}

function vcardFn(vcard: unknown): string | null {
  if (!Array.isArray(vcard)) return null;
  const rows = Array.isArray(vcard[1]) ? vcard[1] : vcard;
  if (!Array.isArray(rows)) return null;
  for (const row of rows) {
    if (!Array.isArray(row)) continue;
    if (String(row[0] || "").toLowerCase() === "fn" && typeof row[3] === "string") return row[3];
  }
  return null;
}

function vcardOrg(vcard: unknown): string | null {
  if (!Array.isArray(vcard)) return null;
  const rows = Array.isArray(vcard[1]) ? vcard[1] : vcard;
  if (!Array.isArray(rows)) return null;
  for (const row of rows) {
    if (!Array.isArray(row)) continue;
    if (String(row[0] || "").toLowerCase() === "org") {
      if (typeof row[3] === "string") return row[3];
      if (Array.isArray(row[3]) && typeof row[3][0] === "string") return row[3][0];
    }
  }
  return null;
}

function walkEntities(
  entities: unknown,
  into: {
    registrar: string | null;
    registrantName: string | null;
    registrantOrg: string | null;
    emails: string[];
    abuseEmails: string[];
  }
) {
  if (!Array.isArray(entities)) return;
  for (const ent of entities) {
    if (!ent || typeof ent !== "object") continue;
    const e = ent as Record<string, unknown>;
    const roles = Array.isArray(e.roles) ? e.roles.map((r) => String(r).toLowerCase()) : [];
    const emails = vcardEmails(e.vcardArray);
    const fn = vcardFn(e.vcardArray);
    const org = vcardOrg(e.vcardArray);

    into.emails.push(...emails);
    if (roles.includes("abuse")) into.abuseEmails.push(...emails);
    if (roles.includes("registrar") && (fn || org) && !into.registrar) {
      into.registrar = org || fn;
    }
    if (roles.includes("registrant")) {
      if (fn && !into.registrantName) into.registrantName = fn;
      if (org && !into.registrantOrg) into.registrantOrg = org;
    }
    // Nested entities (common for registrar abuse contacts)
    if (e.entities) walkEntities(e.entities, into);
  }
}

async function fetchRdap(url: string): Promise<Record<string, unknown> | null> {
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(10_000),
      headers: {
        Accept: "application/rdap+json, application/json",
        "User-Agent": "PARASIITE-Scanner/1.0 (+authorized security scan)",
      },
      redirect: "follow",
    });
    if (!res.ok) return null;
    return (await res.json()) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export async function lookupDomainWhois(hostname: string): Promise<WhoisInfo | null> {
  const domain = registrableDomain(hostname);
  if (!domain || netIsIp(domain) || domain === "localhost") return null;

  const bootstrap = await loadBootstrap();
  const bases = rdapServersForDomain(domain, bootstrap);
  if (!bases.length) {
    return {
      domain,
      source: null,
      registrar: null,
      registrantName: null,
      registrantOrg: null,
      emails: [],
      abuseEmails: [],
      nameServers: [],
      created: null,
      expires: null,
      status: [],
      rawNote: "No RDAP server found for this TLD.",
    };
  }

  let data: Record<string, unknown> | null = null;
  let source: string | null = null;
  for (const base of bases.slice(0, 3)) {
    const url = `${base}/domain/${encodeURIComponent(domain)}`;
    data = await fetchRdap(url);
    if (data) {
      source = url;
      break;
    }
  }

  if (!data) {
    return {
      domain,
      source: null,
      registrar: null,
      registrantName: null,
      registrantOrg: null,
      emails: [],
      abuseEmails: [],
      nameServers: [],
      created: null,
      expires: null,
      status: [],
      rawNote: "RDAP lookup failed or timed out (registry may rate-limit or redact).",
    };
  }

  const collected = {
    registrar: null as string | null,
    registrantName: null as string | null,
    registrantOrg: null as string | null,
    emails: [] as string[],
    abuseEmails: [] as string[],
  };
  walkEntities(data.entities, collected);

  // Events
  let created: string | null = null;
  let expires: string | null = null;
  if (Array.isArray(data.events)) {
    for (const ev of data.events) {
      if (!ev || typeof ev !== "object") continue;
      const e = ev as { eventAction?: string; eventDate?: string };
      const action = (e.eventAction || "").toLowerCase();
      if ((action === "registration" || action === "registered") && e.eventDate) created = e.eventDate;
      if ((action === "expiration" || action === "expired") && e.eventDate) expires = e.eventDate;
    }
  }

  const nameServers: string[] = [];
  if (Array.isArray(data.nameservers)) {
    for (const ns of data.nameservers) {
      if (ns && typeof ns === "object" && typeof (ns as { ldhName?: string }).ldhName === "string") {
        nameServers.push((ns as { ldhName: string }).ldhName.toLowerCase());
      }
    }
  }

  const status = Array.isArray(data.status) ? data.status.map(String) : [];

  // Filter privacy placeholders
  const isRedacted = (s: string) =>
    /redacted|privacy|not disclosed|data protected|whoisguard|contact privacy|select request/i.test(s);

  const emails = uniq(collected.emails).filter((e) => e.includes("@") && !isRedacted(e));
  const abuseEmails = uniq(collected.abuseEmails).filter((e) => e.includes("@") && !isRedacted(e));

  const registrantName =
    collected.registrantName && !isRedacted(collected.registrantName) ? collected.registrantName : null;
  const registrantOrg =
    collected.registrantOrg && !isRedacted(collected.registrantOrg) ? collected.registrantOrg : null;

  const noteParts: string[] = [];
  if (!emails.length && !abuseEmails.length && !registrantName && !registrantOrg) {
    noteParts.push("Registrant details are privacy-redacted; registrar abuse contact may still be useful.");
  }

  return {
    domain,
    source,
    registrar: collected.registrar,
    registrantName,
    registrantOrg,
    emails: emails.slice(0, 15),
    abuseEmails: abuseEmails.slice(0, 10),
    nameServers: uniq(nameServers).slice(0, 12),
    created,
    expires,
    status: status.slice(0, 12),
    rawNote: noteParts.join(" ") || null,
  };
}

export function formatWhoisBlock(w: WhoisInfo): string {
  const lines = [`WHOIS/RDAP domain: ${w.domain}`];
  if (w.registrar) lines.push(`Registrar: ${w.registrar}`);
  if (w.registrantOrg) lines.push(`Registrant org: ${w.registrantOrg}`);
  if (w.registrantName) lines.push(`Registrant name: ${w.registrantName}`);
  if (w.abuseEmails.length) lines.push(`Abuse emails:\n${w.abuseEmails.map((e) => `  - ${e}`).join("\n")}`);
  if (w.emails.length) lines.push(`Registry emails:\n${w.emails.map((e) => `  - ${e}`).join("\n")}`);
  if (w.created) lines.push(`Created: ${w.created}`);
  if (w.expires) lines.push(`Expires: ${w.expires}`);
  if (w.nameServers.length) lines.push(`Name servers: ${w.nameServers.join(", ")}`);
  if (w.status.length) lines.push(`Status: ${w.status.join(", ")}`);
  if (w.source) lines.push(`RDAP: ${w.source}`);
  if (w.rawNote) lines.push(`Note: ${w.rawNote}`);
  return lines.join("\n");
}

export function whoisHasUsefulData(w: WhoisInfo | null | undefined): boolean {
  if (!w) return false;
  return !!(
    w.registrar ||
    w.registrantOrg ||
    w.registrantName ||
    w.emails.length ||
    w.abuseEmails.length ||
    w.nameServers.length
  );
}
