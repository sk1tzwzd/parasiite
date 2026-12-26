/**
 * Lead-generation job sources. All sources are official/public JSON APIs or
 * documented feeds — no HTML scraping of sites (like Indeed/LinkedIn) that
 * forbid it in their ToS. Companies that are actively hiring engineers are
 * strong prospects for security assessments (they ship web apps and have budget).
 */

export type JobBoard =
  | "REMOTIVE"
  | "REMOTEOK"
  | "ARBEITNOW"
  | "ADZUNA"
  | "HN_HIRING"
  | "THEMUSE"
  | "JOBICY";

export type RawJobLead = {
  board: JobBoard;
  company: string;
  title: string;
  location?: string;
  url: string;
  website?: string;
  tags?: string[];
  description?: string;
};

const UA = "PARASIITELeadGen/1.0 (+http://localhost:3000)";

async function getJson<T>(url: string, init?: RequestInit & { timeoutMs?: number }): Promise<T | null> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), init?.timeoutMs ?? 15_000);
  try {
    const res = await fetch(url, {
      ...init,
      signal: ctrl.signal,
      headers: { Accept: "application/json", "User-Agent": UA, ...(init?.headers || {}) },
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

function stripHtml(s: string | undefined | null): string {
  if (!s) return "";
  return s
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&#x27;|&#39;/gi, "'")
    .replace(/\s+/g, " ")
    .trim();
}

/** First plausible external company URL from an HTML/text blob (skips the board's own domain). */
function firstExternalUrl(text: string, boardHost: string): string | undefined {
  const re = /https?:\/\/[^\s<>)"']+/gi;
  for (const raw of text.match(re) ?? []) {
    const cleaned = raw.replace(/[.,;:!?)]+$/, "");
    try {
      const u = new URL(cleaned);
      const host = u.hostname.toLowerCase();
      if (host.includes(boardHost)) continue;
      if (/(github|gitlab|linkedin|twitter|x\.com|facebook|angel\.co|wellfound|greenhouse|lever\.co|ashby)/i.test(host)) continue;
      return u.origin;
    } catch {
      /* ignore */
    }
  }
  return undefined;
}

export async function fetchRemotive(query: string, limit: number): Promise<RawJobLead[]> {
  const url = `https://remotive.com/api/remote-jobs?limit=${limit}${query ? `&search=${encodeURIComponent(query)}` : ""}`;
  const data = await getJson<{
    jobs?: Array<{
      title?: string;
      company_name?: string;
      url?: string;
      candidate_required_location?: string;
      tags?: string[];
      description?: string;
    }>;
  }>(url, { timeoutMs: 18_000 });
  const out: RawJobLead[] = [];
  for (const j of data?.jobs ?? []) {
    if (!j.company_name || !j.url) continue;
    out.push({
      board: "REMOTIVE",
      company: j.company_name.trim(),
      title: (j.title || "Role").trim(),
      location: j.candidate_required_location || "Remote",
      url: j.url,
      tags: j.tags?.slice(0, 8),
      description: stripHtml(j.description).slice(0, 500),
    });
  }
  return out.slice(0, limit);
}

export async function fetchRemoteOk(query: string, limit: number): Promise<RawJobLead[]> {
  const data = await getJson<
    Array<{
      position?: string;
      company?: string;
      url?: string;
      apply_url?: string;
      tags?: string[];
      location?: string;
      description?: string;
      company_logo?: string;
    }>
  >("https://remoteok.com/api", { timeoutMs: 18_000 });
  if (!Array.isArray(data)) return [];
  const q = query.toLowerCase();
  const out: RawJobLead[] = [];
  // First element is a legal/attribution notice — skip entries without a company.
  for (const j of data) {
    if (!j.company || !j.position) continue;
    const hay = `${j.position} ${(j.tags || []).join(" ")} ${j.description || ""}`.toLowerCase();
    if (q && !hay.includes(q)) continue;
    out.push({
      board: "REMOTEOK",
      company: j.company.trim(),
      title: j.position.trim(),
      location: j.location || "Remote",
      url: j.url || j.apply_url || "https://remoteok.com",
      tags: j.tags?.slice(0, 8),
      description: stripHtml(j.description).slice(0, 500),
    });
    if (out.length >= limit) break;
  }
  return out;
}

export async function fetchArbeitnow(query: string, limit: number): Promise<RawJobLead[]> {
  const data = await getJson<{
    data?: Array<{
      company_name?: string;
      title?: string;
      url?: string;
      tags?: string[];
      location?: string;
      remote?: boolean;
      description?: string;
    }>;
  }>("https://www.arbeitnow.com/api/job-board-api", { timeoutMs: 18_000 });
  const q = query.toLowerCase();
  const out: RawJobLead[] = [];
  for (const j of data?.data ?? []) {
    if (!j.company_name || !j.title) continue;
    const hay = `${j.title} ${(j.tags || []).join(" ")}`.toLowerCase();
    if (q && !hay.includes(q)) continue;
    out.push({
      board: "ARBEITNOW",
      company: j.company_name.trim(),
      title: j.title.trim(),
      location: j.location || (j.remote ? "Remote" : ""),
      url: j.url || "https://www.arbeitnow.com",
      tags: j.tags?.slice(0, 8),
      description: stripHtml(j.description).slice(0, 500),
    });
    if (out.length >= limit) break;
  }
  return out;
}

/** Optional: Adzuna aggregates many boards. Requires ADZUNA_APP_ID + ADZUNA_APP_KEY. */
export async function fetchAdzuna(query: string, limit: number): Promise<RawJobLead[]> {
  const appId = process.env.ADZUNA_APP_ID?.trim();
  const appKey = process.env.ADZUNA_APP_KEY?.trim();
  if (!appId || !appKey) return [];
  const country = (process.env.ADZUNA_COUNTRY || "gb").toLowerCase();
  const what = encodeURIComponent(query || "software developer");
  const url = `https://api.adzuna.com/v1/api/jobs/${country}/search/1?app_id=${appId}&app_key=${appKey}&results_per_page=${Math.min(
    limit,
    50
  )}&what=${what}&content-type=application/json`;
  const data = await getJson<{
    results?: Array<{
      title?: string;
      company?: { display_name?: string };
      redirect_url?: string;
      location?: { display_name?: string };
      description?: string;
    }>;
  }>(url, { timeoutMs: 18_000 });
  const out: RawJobLead[] = [];
  for (const j of data?.results ?? []) {
    const company = j.company?.display_name?.trim();
    if (!company || !j.title) continue;
    out.push({
      board: "ADZUNA",
      company,
      title: j.title.trim(),
      location: j.location?.display_name || "",
      url: j.redirect_url || "https://www.adzuna.com",
      description: stripHtml(j.description).slice(0, 500),
    });
    if (out.length >= limit) break;
  }
  return out;
}

/** The Muse — public jobs API (no key). Rich company names + tech roles. */
export async function fetchThemuse(query: string, limit: number): Promise<RawJobLead[]> {
  const q = query.toLowerCase();
  const out: RawJobLead[] = [];
  // Two pages give a healthy pool to filter from without an API key.
  for (let page = 1; page <= 2 && out.length < limit; page += 1) {
    const data = await getJson<{
      results?: Array<{
        name?: string;
        company?: { name?: string };
        refs?: { landing_page?: string };
        locations?: Array<{ name?: string }>;
        contents?: string;
      }>;
    }>(`https://www.themuse.com/api/public/jobs?page=${page}`, { timeoutMs: 18_000 });
    for (const j of data?.results ?? []) {
      const company = j.company?.name?.trim();
      if (!company || !j.name) continue;
      const hay = `${j.name} ${j.contents || ""}`.toLowerCase();
      if (q && !hay.includes(q)) continue;
      out.push({
        board: "THEMUSE",
        company,
        title: j.name.trim(),
        location: j.locations?.[0]?.name || "",
        url: j.refs?.landing_page || "https://www.themuse.com",
        description: stripHtml(j.contents).slice(0, 500),
      });
      if (out.length >= limit) break;
    }
    if (!data?.results?.length) break;
  }
  return out;
}

/** Jobicy — public remote jobs API (no key). Returns company name + listing URL. */
export async function fetchJobicy(query: string, limit: number): Promise<RawJobLead[]> {
  const count = Math.min(Math.max(limit, 5), 50);
  const tag = query ? `&tag=${encodeURIComponent(query)}` : "";
  const data = await getJson<{
    jobs?: Array<{
      jobTitle?: string;
      companyName?: string;
      url?: string;
      jobGeo?: string;
      jobDescription?: string;
    }>;
  }>(`https://jobicy.com/api/v2/remote-jobs?count=${count}${tag}`, { timeoutMs: 18_000 });
  const out: RawJobLead[] = [];
  for (const j of data?.jobs ?? []) {
    if (!j.companyName || !j.jobTitle) continue;
    out.push({
      board: "JOBICY",
      company: j.companyName.trim(),
      title: j.jobTitle.trim(),
      location: j.jobGeo || "Remote",
      url: j.url || "https://jobicy.com",
      description: stripHtml(j.jobDescription).slice(0, 500),
    });
    if (out.length >= limit) break;
  }
  return out;
}

/**
 * Hacker News "Ask HN: Who is hiring?" — the richest source of real company
 * websites. Each top-level comment is one company hiring; comment text usually
 * links to the company's own site.
 */
export async function fetchHnHiring(query: string, limit: number): Promise<RawJobLead[]> {
  const search = await getJson<{
    hits?: Array<{ objectID: string; title?: string; num_comments?: number }>;
  }>("https://hn.algolia.com/api/v1/search?query=Ask%20HN%3A%20Who%20is%20hiring&tags=story&hitsPerPage=5", {
    timeoutMs: 15_000,
  });
  const thread = (search?.hits ?? [])
    .filter((h) => /who is hiring/i.test(h.title || ""))
    .sort((a, b) => (b.num_comments || 0) - (a.num_comments || 0))[0];
  if (!thread) return [];

  const item = await getJson<{
    children?: Array<{ author?: string; text?: string }>;
  }>(`https://hn.algolia.com/api/v1/items/${thread.objectID}`, { timeoutMs: 20_000 });

  const q = query.toLowerCase();
  const out: RawJobLead[] = [];
  for (const c of item?.children ?? []) {
    if (!c.text) continue;
    const text = c.text;
    const plain = stripHtml(text);
    if (q && !plain.toLowerCase().includes(q)) continue;
    // First line is usually "Company | Role | Location | ..."
    const firstLine = plain.split(/[|\n·—-]/)[0]?.trim() || plain.slice(0, 60);
    const company = firstLine.replace(/\s*\(.*?\)\s*/g, "").slice(0, 80).trim();
    if (!company) continue;
    const website = firstExternalUrl(text, "ycombinator.com");
    out.push({
      board: "HN_HIRING",
      company,
      title: "Hiring (HN Who's Hiring)",
      location: /remote/i.test(plain) ? "Remote" : "",
      url: website || `https://news.ycombinator.com/item?id=${thread.objectID}`,
      website,
      description: plain.slice(0, 500),
    });
    if (out.length >= limit) break;
  }
  return out;
}

export const JOB_BOARD_LABELS: Record<JobBoard, string> = {
  REMOTIVE: "Remotive",
  REMOTEOK: "RemoteOK",
  ARBEITNOW: "Arbeitnow",
  ADZUNA: "Adzuna",
  HN_HIRING: "HN Who's Hiring",
  THEMUSE: "The Muse",
  JOBICY: "Jobicy",
};
