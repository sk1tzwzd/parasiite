import { fetchPublicBuffer } from "@/lib/util/public-fetch";
import { isQuestionLike } from "./text";

export type QuestionCandidate = {
  text: string;
  language: string;
  region: string;
  sourceKind: "STACK_EXCHANGE" | "HACKER_NEWS" | "KEYWORD_PLANNER" | "MANUAL" | "EDITORIAL_SEED";
  sourceUrl: string;
  sourceTitle?: string;
  sourcePublishedAt?: Date;
  signal: number;
};

type JsonObject = Record<string, unknown>;

function object(value: unknown): JsonObject | null {
  return value && typeof value === "object" ? (value as JsonObject) : null;
}

function decodeEntities(value: string): string {
  return value
    .replace(/&#(\d+);/g, (_, code: string) => String.fromCodePoint(Number(code)))
    .replace(/&#x([a-f0-9]+);/gi, (_, code: string) => String.fromCodePoint(Number.parseInt(code, 16)))
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function parseStackExchangeQuestions(payload: unknown): QuestionCandidate[] {
  const root = object(payload);
  const items = Array.isArray(root?.items) ? root.items : [];
  const out: QuestionCandidate[] = [];
  for (const item of items) {
    const row = object(item);
    const title = typeof row?.title === "string" ? decodeEntities(row.title) : "";
    const link = typeof row?.link === "string" ? row.link : "";
    if (!title || !link || !isQuestionLike(title) || title.length < 12) continue;
    const score = typeof row?.score === "number" ? row.score : 0;
    const answerCount = typeof row?.answer_count === "number" ? row.answer_count : 0;
    const created = typeof row?.creation_date === "number" ? new Date(row.creation_date * 1_000) : undefined;
    out.push({
      text: title.slice(0, 500),
      language: "en",
      region: "GLOBAL",
      sourceKind: "STACK_EXCHANGE",
      sourceUrl: link,
      sourceTitle: "Stack Exchange · Information Security",
      ...(created && !Number.isNaN(created.getTime()) ? { sourcePublishedAt: created } : {}),
      signal: Math.max(0, Math.min(100, score + answerCount * 2)),
    });
  }
  return out.slice(0, 30);
}

export function parseHackerNewsQuestions(payload: unknown): QuestionCandidate[] {
  const root = object(payload);
  const hits = Array.isArray(root?.hits) ? root.hits : [];
  const out: QuestionCandidate[] = [];
  for (const hit of hits) {
    const row = object(hit);
    const title = typeof row?.title === "string" ? decodeEntities(row.title) : "";
    const id = typeof row?.objectID === "string" ? row.objectID : "";
    if (!title || !id || !isQuestionLike(title) || title.length < 12) continue;
    const points = typeof row?.points === "number" ? row.points : 0;
    const comments = typeof row?.num_comments === "number" ? row.num_comments : 0;
    const createdRaw = typeof row?.created_at === "string" ? row.created_at : "";
    const created = createdRaw ? new Date(createdRaw) : undefined;
    out.push({
      text: title.slice(0, 500),
      language: "en",
      region: "GLOBAL",
      sourceKind: "HACKER_NEWS",
      sourceUrl: `https://news.ycombinator.com/item?id=${encodeURIComponent(id)}`,
      sourceTitle: "Hacker News",
      ...(created && !Number.isNaN(created.getTime()) ? { sourcePublishedAt: created } : {}),
      signal: Math.max(0, Math.min(100, points + comments * 2)),
    });
  }
  return out.slice(0, 30);
}

async function fetchJson(url: string): Promise<unknown | null> {
  const response = await fetchPublicBuffer(url, {
    maxBytes: 512_000,
    timeoutMs: 15_000,
    headers: {
      Accept: "application/json",
      "User-Agent": "PARASIITE-Editorial/1.0 (+http://localhost:3000/blog)",
    },
  });
  if (!response || !/json/i.test(response.contentType)) return null;
  try {
    return JSON.parse(response.buffer.toString("utf8"));
  } catch {
    return null;
  }
}

export async function collectPublicQuestions(options: {
  stackExchange?: boolean;
  hackerNews?: boolean;
  maxPerSource?: number;
} = {}): Promise<{ candidates: QuestionCandidate[]; errors: string[] }> {
  const max = Math.max(1, Math.min(options.maxPerSource ?? 20, 30));
  const errors: string[] = [];
  const requests: Array<Promise<QuestionCandidate[]>> = [];

  if (options.stackExchange !== false) {
    requests.push(
      fetchJson(
        "https://api.stackexchange.com/2.3/questions?site=security&order=desc&sort=week&pagesize=30&filter=default"
      )
        .then((payload) => (payload ? parseStackExchangeQuestions(payload) : []))
        .catch((error: unknown) => {
          errors.push(`Stack Exchange: ${(error as Error).message}`);
          return [];
        })
    );
  }

  if (options.hackerNews !== false) {
    requests.push(
      fetchJson(
        "https://hn.algolia.com/api/v1/search_by_date?query=cybersecurity&tags=story&hitsPerPage=50"
      )
        .then((payload) => (payload ? parseHackerNewsQuestions(payload) : []))
        .catch((error: unknown) => {
          errors.push(`Hacker News: ${(error as Error).message}`);
          return [];
        })
    );
  }

  const groups = await Promise.all(requests);
  const seen = new Set<string>();
  const candidates: QuestionCandidate[] = [];
  // Interleave providers so one high-volume source cannot monopolise the queue.
  const length = Math.max(0, ...groups.map((group) => group.length));
  for (let index = 0; index < length; index++) {
    for (const group of groups) {
      const item = group[index];
      if (!item) continue;
      const key = item.text.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      candidates.push(item);
      if (candidates.length >= max * groups.length) break;
    }
  }
  return { candidates: candidates.slice(0, max * 2), errors };
}
