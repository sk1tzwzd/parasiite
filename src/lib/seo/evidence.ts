import { prisma } from "@/lib/db";
import { fetchPublicBuffer } from "@/lib/util/public-fetch";
import { contentHash, normalizeText } from "./text";
import type { ArticleSource } from "./types";

type CatalogSource = {
  url: string;
  publisher: string;
  title: string;
  topics: string[];
  format?: "html" | "kev-json";
};

/**
 * Deliberately small, official evidence set. These pages are fetched for
 * grounding only; the article generation prompt is told not to copy prose.
 */
export const EVIDENCE_CATALOG: CatalogSource[] = [
  {
    url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    publisher: "CISA",
    title: "Known Exploited Vulnerabilities Catalog",
    topics: ["threat", "vulnerability", "ransomware", "exploit", "current"],
    format: "kev-json",
  },
  {
    url: "https://www.cisa.gov/news-events/cybersecurity-advisories",
    publisher: "CISA",
    title: "Cybersecurity Advisories",
    topics: ["threat", "current", "vulnerability", "ransomware"],
  },
  {
    url: "https://www.nist.gov/cyberframework",
    publisher: "NIST",
    title: "Cybersecurity Framework",
    topics: ["framework", "risk", "program", "business", "compliance"],
  },
  {
    url: "https://owasp.org/www-project-top-ten/",
    publisher: "OWASP",
    title: "OWASP Top 10",
    topics: ["web", "application", "vulnerability", "software", "api"],
  },
  {
    url: "https://owasp.org/www-project-application-security-verification-standard/",
    publisher: "OWASP",
    title: "Application Security Verification Standard",
    topics: ["web", "application", "testing", "requirements", "audit"],
  },
  {
    url: "https://genai.owasp.org/llm-top-10/",
    publisher: "OWASP GenAI",
    title: "OWASP Top 10 for LLM Applications",
    topics: ["ai", "llm", "model", "prompt", "agent", "threat"],
  },
  {
    url: "https://atlas.mitre.org/",
    publisher: "MITRE",
    title: "ATLAS: Adversarial Threat Landscape for AI Systems",
    topics: ["ai", "llm", "model", "threat", "attack"],
  },
  {
    url: "https://www.nist.gov/itl/ai-risk-management-framework",
    publisher: "NIST",
    title: "AI Risk Management Framework",
    topics: ["ai", "risk", "governance", "model"],
  },
  {
    url: "https://www.cisa.gov/securebydesign",
    publisher: "CISA",
    title: "Secure by Design",
    topics: ["software", "product", "design", "security", "program"],
  },
  {
    url: "https://www.ncsc.gov.uk/section/advice-guidance/all-topics",
    publisher: "NCSC",
    title: "Cyber Security Advice and Guidance",
    topics: ["business", "program", "identity", "cloud", "threat"],
  },
  {
    url: "https://www.cisa.gov/cyber-guidance-small-businesses",
    publisher: "CISA",
    title: "Cyber Guidance for Small Businesses",
    topics: ["small business", "program", "identity", "backup", "risk"],
  },
];

function relevance(question: string, source: CatalogSource): number {
  const text = normalizeText(question);
  return source.topics.reduce((score, topic) => (text.includes(topic) ? score + 3 : score), 0);
}

function decode(value: string): string {
  return value
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&nbsp;/g, " ");
}

function extractHtml(document: string): { title: string; text: string } {
  const title =
    decode(document.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)/i)?.[1] ?? "") ||
    decode(document.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] ?? "");
  const text = decode(
    document
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<nav[\s\S]*?<\/nav>/gi, " ")
      .replace(/<footer[\s\S]*?<\/footer>/gi, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " ")
      .trim()
  );
  return { title: title.slice(0, 300), text: text.slice(0, 7_000) };
}

function extractKev(document: string): { title: string; text: string } {
  const parsed = JSON.parse(document) as {
    vulnerabilities?: Array<{
      cveID?: string;
      vendorProject?: string;
      product?: string;
      vulnerabilityName?: string;
      dateAdded?: string;
      knownRansomwareCampaignUse?: string;
    }>;
  };
  const rows = [...(parsed.vulnerabilities ?? [])]
    .sort((a, b) => String(b.dateAdded ?? "").localeCompare(String(a.dateAdded ?? "")))
    .slice(0, 10);
  return {
    title: "CISA Known Exploited Vulnerabilities Catalog",
    text:
      "Newest entries in CISA's known-exploited catalogue at retrieval time. " +
      rows
        .map(
          (row) =>
            `${row.cveID ?? "CVE"} — ${row.vendorProject ?? "vendor"} ${row.product ?? "product"}: ${row.vulnerabilityName ?? "known exploited vulnerability"}; added ${row.dateAdded ?? "unknown"}${row.knownRansomwareCampaignUse ? `; ransomware use: ${row.knownRansomwareCampaignUse}` : ""}.`
        )
        .join(" "),
  };
}

const USER_AGENT = "PARASIITE-Editorial/1.0 (+http://localhost:3000/blog)";

async function fetchEvidence(source: CatalogSource): Promise<void> {
  const response = await fetchPublicBuffer(source.url, {
    maxBytes: source.format === "kev-json" ? 8_000_000 : 1_500_000,
    timeoutMs: 25_000,
    headers: {
      Accept: source.format === "kev-json" ? "application/json" : "text/html,application/xhtml+xml",
      "User-Agent": USER_AGENT,
    },
  });
  if (!response) {
    await prisma.seoEvidenceSource.upsert({
      where: { canonicalUrl: source.url },
      create: {
        url: source.url,
        canonicalUrl: source.url,
        title: source.title,
        publisher: source.publisher,
        status: "ERROR",
        error: "Fetch failed or response exceeded the byte cap.",
      },
      update: { status: "ERROR", error: "Fetch failed or response exceeded the byte cap.", fetchedAt: new Date() },
    });
    return;
  }
  const body = response.buffer.toString("utf8");
  const extracted =
    source.format === "kev-json"
      ? extractKev(body)
      : extractHtml(body);
  if (!extracted.text || extracted.text.length < 80) {
    throw new Error("Evidence page had insufficient readable text.");
  }
  await prisma.seoEvidenceSource.upsert({
    where: { canonicalUrl: source.url },
    create: {
      url: source.url,
      canonicalUrl: source.url,
      title: extracted.title || source.title,
      publisher: source.publisher,
      fetchedAt: new Date(),
      status: "READY",
      contentHash: contentHash(extracted.text),
      excerpt: extracted.text,
      contentType: response.contentType,
    },
    update: {
      url: source.url,
      title: extracted.title || source.title,
      publisher: source.publisher,
      fetchedAt: new Date(),
      status: "READY",
      contentHash: contentHash(extracted.text),
      excerpt: extracted.text,
      contentType: response.contentType,
      error: null,
    },
  });
}

/** Fetch a few official sources slowly, preferring pages relevant to the topic. */
export async function refreshEvidenceSources(options: {
  question?: string;
  max?: number;
  force?: boolean;
} = {}): Promise<{ fetched: number; failed: number }> {
  const max = Math.max(1, Math.min(options.max ?? 3, 5));
  const existing = await prisma.seoEvidenceSource.findMany({
    select: { canonicalUrl: true, fetchedAt: true },
  });
  const fetchedAt = new Map(existing.map((row) => [row.canonicalUrl, row.fetchedAt]));
  const cutoff = Date.now() - 20 * 60 * 60_000;
  const candidates = [...EVIDENCE_CATALOG]
    .sort((a, b) => relevance(options.question ?? "", b) - relevance(options.question ?? "", a))
    .filter((source) => {
      const last = fetchedAt.get(source.url);
      return options.force === true || !last || last.getTime() < cutoff;
    })
    .slice(0, max);

  let fetched = 0;
  let failed = 0;
  for (let index = 0; index < candidates.length; index++) {
    if (index > 0) await new Promise((resolve) => setTimeout(resolve, 1_500));
    try {
      await fetchEvidence(candidates[index]!);
      fetched += 1;
    } catch (error) {
      failed += 1;
      const source = candidates[index]!;
      await prisma.seoEvidenceSource.upsert({
        where: { canonicalUrl: source.url },
        create: {
          url: source.url,
          canonicalUrl: source.url,
          title: source.title,
          publisher: source.publisher,
          status: "ERROR",
          error: (error as Error).message.slice(0, 500),
        },
        update: { status: "ERROR", error: (error as Error).message.slice(0, 500), fetchedAt: new Date() },
      }).catch(() => null);
    }
  }
  return { fetched, failed };
}

export type EvidencePacket = {
  sources: Array<ArticleSource & { excerpt: string }>;
  asOf: string;
};

/** Build a bounded, topic-relevant evidence packet for the generator. */
export async function getEvidencePacket(question: string, limit = 4): Promise<EvidencePacket | null> {
  const sources = await prisma.seoEvidenceSource.findMany({
    where: {
      status: "READY",
      excerpt: { not: null },
      fetchedAt: { gte: new Date(Date.now() - 7 * 86_400_000) },
    },
    orderBy: { fetchedAt: "desc" },
    take: 20,
  });
  const ranked = sources
    .map((source) => {
      const catalog = EVIDENCE_CATALOG.find((item) => item.url === source.canonicalUrl);
      return {
        source,
        score: catalog ? relevance(question, catalog) : 0,
      };
    })
    .sort((a, b) => b.score - a.score);
  const selected = ranked.slice(0, Math.max(2, Math.min(limit, 5))).map((item) => item.source);
  if (selected.length < 2) return null;
  return {
    asOf: new Date().toISOString().slice(0, 10),
    sources: selected.map((source) => ({
      url: source.canonicalUrl,
      title: source.title,
      publisher: source.publisher,
      excerpt: (source.excerpt ?? "").slice(0, 4_500),
    })),
  };
}
