import { prisma } from "@/lib/db";
import { getClient, CLAUDE_MODEL } from "@/lib/claude";
import Anthropic from "@anthropic-ai/sdk";
import {
  JOB_BOARD_LABELS,
  fetchAdzuna,
  fetchArbeitnow,
  fetchHnHiring,
  fetchJobicy,
  fetchRemoteOk,
  fetchRemotive,
  fetchThemuse,
  type JobBoard,
  type RawJobLead,
} from "./job-sources";

export const ALL_JOB_BOARDS: JobBoard[] = [
  "REMOTIVE",
  "REMOTEOK",
  "ARBEITNOW",
  "HN_HIRING",
  "THEMUSE",
  "JOBICY",
  "ADZUNA",
];

export type GenerateLeadsInput = {
  userId: string;
  query?: string;
  boards?: JobBoard[];
  limitPerBoard?: number;
  maxLeads?: number;
  enrich?: boolean;
};

export type GeneratedLead = {
  company: string;
  website: string | null;
  title: string;
  location: string;
  board: JobBoard;
  sourceUrl: string;
  note: string;
};

function normCompany(name: string): string {
  return name
    .toLowerCase()
    .replace(/\b(inc|llc|ltd|gmbh|co|corp|company|technologies|technology|labs|software|solutions)\b/g, "")
    .replace(/[^a-z0-9]/g, "")
    .trim();
}

function hostFromUrl(url: string | undefined | null): string | null {
  if (!url) return null;
  try {
    return new URL(url).hostname.replace(/^www\./, "").toLowerCase();
  } catch {
    return null;
  }
}

async function gatherRaw(input: GenerateLeadsInput): Promise<RawJobLead[]> {
  const boards = input.boards?.length ? input.boards : ALL_JOB_BOARDS;
  const query = (input.query || "").trim();
  const per = Math.min(Math.max(input.limitPerBoard ?? 20, 5), 50);

  const tasks: Promise<RawJobLead[]>[] = [];
  if (boards.includes("REMOTIVE")) tasks.push(fetchRemotive(query, per));
  if (boards.includes("REMOTEOK")) tasks.push(fetchRemoteOk(query, per));
  if (boards.includes("ARBEITNOW")) tasks.push(fetchArbeitnow(query, per));
  if (boards.includes("HN_HIRING")) tasks.push(fetchHnHiring(query, per));
  if (boards.includes("THEMUSE")) tasks.push(fetchThemuse(query, per));
  if (boards.includes("JOBICY")) tasks.push(fetchJobicy(query, per));
  if (boards.includes("ADZUNA")) tasks.push(fetchAdzuna(query, per));

  const settled = await Promise.allSettled(tasks);
  const raw: RawJobLead[] = [];
  for (const s of settled) {
    if (s.status === "fulfilled") raw.push(...s.value);
  }
  return raw;
}

/** Merge multiple postings per company into one candidate. */
function dedupe(raw: RawJobLead[]): Map<string, { lead: RawJobLead; roles: string[] }> {
  const byCompany = new Map<string, { lead: RawJobLead; roles: string[] }>();
  for (const r of raw) {
    const key = normCompany(r.company);
    if (!key) continue;
    const existing = byCompany.get(key);
    if (existing) {
      if (!existing.roles.includes(r.title)) existing.roles.push(r.title);
      // Prefer an entry that has a real website
      if (!existing.lead.website && r.website) existing.lead.website = r.website;
    } else {
      byCompany.set(key, { lead: { ...r }, roles: [r.title] });
    }
  }
  return byCompany;
}

type Enrichment = { company: string; website: string | null; note: string };

/**
 * Ask Claude to (a) keep companies that plausibly ship web/SaaS products worth a
 * security assessment, and (b) infer a likely official website when missing.
 * Guessed domains are clearly marked as unverified in the note. Fails open:
 * returns [] on any error and the caller falls back to raw data.
 */
async function enrichWithClaude(
  companies: { company: string; roles: string[]; website: string | null }[]
): Promise<Enrichment[]> {
  if (companies.length === 0) return [];
  try {
    const anthropic = getClient();
    const list = companies
      .slice(0, 40)
      .map((c, i) => `${i + 1}. ${c.company}${c.website ? ` (site: ${c.website})` : ""} — hiring: ${c.roles.slice(0, 3).join(", ")}`)
      .join("\n");

    const message = await anthropic.messages.create({
      model: CLAUDE_MODEL,
      max_tokens: 2000,
      system: `You qualify B2B leads for a web/app security testing agency.
Input: companies that are actively hiring engineers.
Return ONLY JSON: {"leads":[{"company":"...","website":"...","note":"..."}]}
Rules:
- Always write company names and notes in English.
- Keep companies that plausibly run public web apps / SaaS / customer portals (good security prospects). Drop pure staffing agencies, recruiters, and obviously non-web businesses.
- website: use the provided site if present. Otherwise infer the most likely official homepage from the company name. If you infer it, you MUST prefix the note with "unverified domain:". If you cannot reasonably guess, use null.
- note: one concise sentence on why they're a fit (what they likely build + hiring signal). Max 160 chars.
- Max 30 leads. No markdown, no prose outside JSON.`,
      messages: [{ role: "user", content: list }],
    });

    const text = message.content
      .filter((b): b is Anthropic.TextBlock => b.type === "text")
      .map((b) => b.text)
      .join("\n");
    const start = text.indexOf("{");
    const end = text.lastIndexOf("}");
    if (start < 0 || end <= start) return [];
    const parsed = JSON.parse(text.slice(start, end + 1)) as {
      leads?: Array<{ company?: string; website?: string | null; note?: string }>;
    };
    return (parsed.leads ?? [])
      .filter((l) => l.company)
      .map((l) => ({
        company: String(l.company).slice(0, 160),
        website: l.website ? String(l.website).slice(0, 400) : null,
        note: (l.note || "").slice(0, 200),
      }));
  } catch (e) {
    console.error("[leads/generate] enrichment failed:", (e as Error).message);
    return [];
  }
}

function normalizeWebsite(raw: string | null): string | null {
  if (!raw) return null;
  let s = raw.trim();
  if (!s) return null;
  if (!/^https?:\/\//i.test(s)) s = `https://${s}`;
  try {
    const u = new URL(s);
    return `${u.protocol}//${u.hostname.replace(/^www\./, "")}`;
  } catch {
    return null;
  }
}

export type GenerateLeadsResult = {
  fetched: number;
  companies: number;
  created: number;
  deduped: number;
  boards: JobBoard[];
  enriched: boolean;
  leads: GeneratedLead[];
};

export async function generateLeads(input: GenerateLeadsInput): Promise<GenerateLeadsResult> {
  const boards = input.boards?.length ? input.boards : ALL_JOB_BOARDS;
  const maxLeads = Math.min(Math.max(input.maxLeads ?? 40, 1), 100);

  const raw = await gatherRaw(input);
  const byCompany = dedupe(raw);

  const companies = [...byCompany.values()].map((v) => ({
    company: v.lead.company,
    roles: v.roles,
    website: normalizeWebsite(v.lead.website || v.lead.url) && v.lead.website ? normalizeWebsite(v.lead.website) : null,
    board: v.lead.board,
    sourceUrl: v.lead.url,
    location: v.lead.location || "",
  }));

  let enrichments: Enrichment[] = [];
  const wantEnrich = input.enrich !== false;
  if (wantEnrich) {
    enrichments = await enrichWithClaude(
      companies.map((c) => ({ company: c.company, roles: c.roles, website: c.website }))
    );
  }
  const enrichMap = new Map(enrichments.map((e) => [normCompany(e.company), e]));

  // Build final candidate list. If Claude enriched, keep only enriched companies
  // (it already filtered to good fits); otherwise keep all deduped companies.
  const chosen = (enrichments.length > 0 ? companies.filter((c) => enrichMap.has(normCompany(c.company))) : companies).slice(
    0,
    maxLeads
  );

  // Preload existing leads for dedupe against the CRM
  const existing = await prisma.businessLead.findMany({
    where: { userId: input.userId },
    select: { company: true, website: true },
  });
  const existingCompanies = new Set(existing.map((e) => normCompany(e.company || "")).filter(Boolean));
  const existingHosts = new Set(existing.map((e) => hostFromUrl(e.website)).filter(Boolean) as string[]);

  const created: GeneratedLead[] = [];
  let dedupedCount = 0;

  for (const c of chosen) {
    const enrich = enrichMap.get(normCompany(c.company));
    const website = normalizeWebsite(enrich?.website ?? c.website);
    const host = hostFromUrl(website);

    if (existingCompanies.has(normCompany(c.company)) || (host && existingHosts.has(host))) {
      dedupedCount += 1;
      continue;
    }

    const roleList = byCompany.get(normCompany(c.company))?.roles.slice(0, 4).join(", ") || c.roles.slice(0, 4).join(", ");
    const noteParts = [
      enrich?.note || `Actively hiring (${roleList || "engineering"}).`,
      `Source: ${JOB_BOARD_LABELS[c.board]}${c.location ? ` · ${c.location}` : ""}`,
      `Listing: ${c.sourceUrl}`,
    ];

    const lead = await prisma.businessLead.create({
      data: {
        userId: input.userId,
        source: "JOBS",
        status: "NEW",
        company: c.company.slice(0, 160),
        website: website?.slice(0, 500) || null,
        notes: noteParts.join("\n").slice(0, 4000),
      },
    });

    existingCompanies.add(normCompany(c.company));
    if (host) existingHosts.add(host);

    created.push({
      company: lead.company || c.company,
      website: lead.website,
      title: roleList || "Hiring",
      location: c.location,
      board: c.board,
      sourceUrl: c.sourceUrl,
      note: enrich?.note || noteParts[0],
    });
  }

  return {
    fetched: raw.length,
    companies: byCompany.size,
    created: created.length,
    deduped: dedupedCount,
    boards,
    enriched: enrichments.length > 0,
    leads: created,
  };
}

