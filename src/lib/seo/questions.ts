import { prisma } from "@/lib/db";
import type { QuestionCandidate } from "./question-sources";
import { fingerprint, isQuestionLike, normalizeText } from "./text";

const PRODUCT_TERMS: Array<[RegExp, number]> = [
  [/\b(cyber|security|cybersecurity|infosec)\b/i, 12],
  [/\b(vulnerab|exploit|breach|ransomware|malware|phish)/i, 10],
  [/\b(scanner|scan|test|testing|assessment|audit|pentest)/i, 9],
  [/\b(small business|startup|team|company|enterprise|agency)\b/i, 8],
  [/\b(ai|llm|model|prompt|gpu|inference)\b/i, 8],
  [/\b(expos|leak|secret|credential|database|api|cloud)\b/i, 7],
  [/\b(best|top|recommend|worth|choose|compare|versus|vs)\b/i, 6],
  [/\b(compliance|soc 2|iso 27001|nist|hipaa|gdpr)\b/i, 5],
  [/\b(learn|career|beginner|start)\b/i, 2],
];

export function questionScore(text: string, signal: number, observedAt = new Date()): number {
  let score = 20 + Math.min(25, Math.max(0, signal) / 4);
  for (const [pattern, weight] of PRODUCT_TERMS) {
    if (pattern.test(text)) score += weight;
  }
  const ageDays = Math.max(0, (Date.now() - observedAt.getTime()) / 86_400_000);
  score += Math.max(0, 12 - ageDays * 0.2);
  if (text.length > 180) score -= 4;
  if (!isQuestionLike(text)) score -= 15;
  return Math.max(0, Math.min(100, Math.round(score)));
}

const CLUSTER_STOP_WORDS = new Set([
  "the", "what", "when", "where", "which", "who", "why", "how", "should", "could",
  "would", "about", "with", "from", "that", "this", "your", "their", "there", "have",
]);

export function questionClusterKey(text: string): string {
  const meaningful = normalizeText(text)
    .replace(/[^a-z0-9\s-]/g, " ")
    .split(/\s+/)
    .filter((token) => token.length > 2 && !CLUSTER_STOP_WORDS.has(token))
    .slice(0, 8)
    .sort();
  return meaningful.slice(0, 6).join("-");
}

async function upsertCandidate(
  creatorId: string,
  candidate: QuestionCandidate
): Promise<"created" | "updated" | "skipped"> {
  const text = candidate.text.replace(/\s+/g, " ").trim();
  if (!isQuestionLike(text) || text.length < 12) return "skipped";
  const key = fingerprint(text);
  const clusterKey = questionClusterKey(text);
  const existing = await prisma.seoQuestion.findUnique({
    where: {
      creatorId_fingerprint_language_region: {
        creatorId,
        fingerprint: key,
        language: candidate.language,
        region: candidate.region,
      },
    },
    select: { id: true, score: true, status: true },
  });
  const score = questionScore(text, candidate.signal, candidate.sourcePublishedAt ?? new Date());
  if (existing) {
    await prisma.seoQuestion.update({
      where: { id: existing.id },
      data: {
        lastSeenAt: new Date(),
        signal: Math.max(candidate.signal, 0),
        score: Math.max(score, existing.score),
        ...(candidate.sourceUrl ? { sourceUrl: candidate.sourceUrl } : {}),
        ...(candidate.sourceTitle ? { sourceTitle: candidate.sourceTitle } : {}),
      },
    });
    return "updated";
  }

  const representative = await prisma.seoQuestion.findFirst({
    where: {
      creatorId,
      clusterKey,
      status: { in: ["QUEUED", "RUNNING"] },
    },
    orderBy: { firstSeenAt: "asc" },
    select: { id: true },
  });
  await prisma.seoQuestion.create({
    data: {
      creatorId,
      text,
      fingerprint: key,
      language: candidate.language,
      region: candidate.region,
      sourceKind: candidate.sourceKind,
      sourceUrl: candidate.sourceUrl,
      sourceTitle: candidate.sourceTitle,
      sourcePublishedAt: candidate.sourcePublishedAt,
      signal: Math.max(0, candidate.signal),
      score,
      clusterKey,
      status: representative ? "CLUSTERED" : "QUEUED",
      notes: representative ? "Near-duplicate grouped under an earlier queued question." : null,
    },
  });
  return "created";
}

export async function ingestQuestionCandidates(
  creatorId: string,
  candidates: QuestionCandidate[]
): Promise<{ created: number; updated: number; skipped: number }> {
  let created = 0;
  let updated = 0;
  let skipped = 0;
  for (const candidate of candidates.slice(0, 100)) {
    try {
      const result = await upsertCandidate(creatorId, candidate);
      if (result === "created") created += 1;
      else if (result === "updated") updated += 1;
      else skipped += 1;
    } catch (error) {
      console.error("[seo] question ingest failed:", (error as Error).message);
      skipped += 1;
    }
  }
  return { created, updated, skipped };
}

export async function ingestQuestionInput(
  creatorId: string,
  input: {
    text: string;
    language?: string;
    region?: string;
    sourceUrl?: string;
    sourceTitle?: string;
    sourceKind?: QuestionCandidate["sourceKind"] | "MANUAL" | "KEYWORD_PLANNER" | "EDITORIAL_SEED";
  }
): Promise<"created" | "updated" | "skipped"> {
  return upsertCandidate(creatorId, {
    text: input.text,
    language: input.language ?? "en",
    region: input.region ?? "GLOBAL",
    sourceKind: input.sourceKind ?? "MANUAL",
    sourceUrl: input.sourceUrl ?? "",
    sourceTitle: input.sourceTitle,
    signal: 20,
  });
}

export async function topQuestionCandidates(creatorId: string, limit = 5) {
  return prisma.seoQuestion.findMany({
    where: { creatorId, status: "QUEUED" },
    orderBy: [{ score: "desc" }, { firstSeenAt: "asc" }],
    take: Math.max(1, Math.min(limit, 20)),
  });
}

export async function approveQuestionForResearch(creatorId: string, questionId: string): Promise<boolean> {
  const updated = await prisma.seoQuestion.updateMany({
    where: { id: questionId, creatorId, status: { in: ["CLUSTERED", "SKIPPED"] } },
    data: { status: "QUEUED", clusterKey: null, notes: "Promoted manually from the research queue." },
  });
  return updated.count > 0;
}

export async function skipQuestion(creatorId: string, questionId: string): Promise<boolean> {
  const updated = await prisma.seoQuestion.updateMany({
    where: { id: questionId, creatorId, status: { in: ["QUEUED", "CLUSTERED"] } },
    data: { status: "SKIPPED", notes: "Skipped manually." },
  });
  return updated.count > 0;
}
