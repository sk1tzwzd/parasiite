import { prisma } from "@/lib/db";
import { canAutoPublish } from "./quality";
import { localDayStartUtc } from "./time";
import { parseJson, qualityResultSchema, sourceSchema, type QualityResult } from "./types";

function qualityFrom(raw: string): QualityResult {
  return parseJson(raw, qualityResultSchema, {
    score: 0,
    issues: [],
    wordCount: 0,
    headingCount: 0,
    sourceCount: 0,
    similarity: 0,
  });
}

function sourceCountFrom(raw: string): number {
  return parseJson(raw, sourceSchema.array(), []).length;
}

export async function publishArticle(
  creatorId: string,
  articleId: string,
  options: { auto?: boolean; ignoreQuality?: boolean; now?: Date } = {}
): Promise<{ published: boolean; reason?: string }> {
  const article = await prisma.seoArticle.findFirst({
    where: { id: articleId, creatorId, status: { in: ["DRAFT", "REVIEW"] } },
  });
  if (!article) return { published: false, reason: "Article is not an unpublished editorial item." };
  if (article.currentVersion < 1) return { published: false, reason: "Article has no content version." };
  const version = await prisma.seoArticleVersion.findUnique({
    where: { articleId_versionNumber: { articleId, versionNumber: article.currentVersion } },
  });
  if (!version) return { published: false, reason: "Current article version is missing." };
  const quality = qualityFrom(version.qualityJson);
  const sourceCount = sourceCountFrom(version.sourcesJson);
  if (sourceCount < 2) return { published: false, reason: "Publish requires at least two cited sources." };
  if (options.auto && !canAutoPublish({ ...quality, sourceCount })) {
    return { published: false, reason: `Quality gates not met (score ${quality.score}/100).` };
  }
  if (!options.ignoreQuality && quality.score < 60) {
    return { published: false, reason: `Quality score ${quality.score} is below the manual publish floor of 60.` };
  }

  const now = options.now ?? new Date();
  const updated = await prisma.seoArticle.updateMany({
    where: { id: article.id, status: { in: ["DRAFT", "REVIEW"] } },
    data: {
      status: "PUBLISHED",
      publishedAt: now,
      autoPublished: options.auto === true,
      lastReviewedAt: options.auto ? article.lastReviewedAt : now,
    },
  });
  if (updated.count !== 1) return { published: false, reason: "Article changed while publishing; retry." };
  await prisma.seoAuditEvent.create({
    data: {
      actorId: options.auto ? null : creatorId,
      articleId: article.id,
      action: options.auto ? "AUTO_PUBLISHED" : "PUBLISHED",
      detail: `version=${article.currentVersion}; quality=${quality.score}; sources=${sourceCount}`,
    },
  });
  return { published: true };
}

export async function unpublishArticle(creatorId: string, articleId: string): Promise<boolean> {
  const article = await prisma.seoArticle.findFirst({
    where: { id: articleId, creatorId, status: "PUBLISHED" },
    select: { id: true },
  });
  if (!article) return false;
  await prisma.seoArticle.update({
    where: { id: article.id },
    data: { status: "REVIEW", publishedAt: null, autoPublished: false },
  });
  await prisma.seoAuditEvent.create({
    data: { actorId: creatorId, articleId: article.id, action: "UNPUBLISHED" },
  });
  return true;
}

export async function countPublishedToday(
  creatorId: string,
  timezone: string,
  now = new Date()
): Promise<number> {
  const dayStart = localDayStartUtc(now, timezone);
  return prisma.seoArticle.count({
    where: {
      creatorId,
      autoPublished: true,
      status: "PUBLISHED",
      publishedAt: { gte: dayStart, lte: now },
    },
  });
}

export async function countGeneratedToday(
  creatorId: string,
  timezone: string,
  now = new Date()
): Promise<number> {
  const dayStart = localDayStartUtc(now, timezone);
  return prisma.seoArticle.count({
    where: { creatorId, createdAt: { gte: dayStart, lte: now } },
  });
}

/** Publish only quality-gated REVIEW drafts, never filling the quota with weak copy. */
export async function publishNextReviewed(
  creatorId: string,
  options: { timezone: string; dailyCap: number; now?: Date } = { timezone: "UTC", dailyCap: 1 }
): Promise<{ published: Array<{ id: string; slug: string }>; errors: string[] }> {
  const now = options.now ?? new Date();
  const publishedToday = await countPublishedToday(creatorId, options.timezone, now);
  const remaining = Math.max(0, Math.min(2, options.dailyCap) - publishedToday);
  if (remaining === 0) return { published: [], errors: [] };

  const candidates = await prisma.seoArticle.findMany({
    where: { creatorId, status: "REVIEW", qualityScore: { gte: 82 }, currentVersion: { gt: 0 } },
    orderBy: [{ qualityScore: "desc" }, { createdAt: "asc" }],
    take: remaining * 3,
  });
  const published: Array<{ id: string; slug: string }> = [];
  const errors: string[] = [];
  for (const article of candidates) {
    if (published.length >= remaining) break;
    try {
      const result = await publishArticle(creatorId, article.id, { auto: true, now });
      if (result.published) published.push({ id: article.id, slug: article.slug });
      else if (result.reason) errors.push(`${article.slug}: ${result.reason}`);
    } catch (error) {
      errors.push(`${article.slug}: ${(error as Error).message}`);
    }
  }
  return { published, errors };
}
