import { prisma } from "@/lib/db";
import { assessArticle } from "./quality";
import { articlePlainText, contentHash } from "./text";
import { articleBlockSchema, articlePayloadSchema, parseJson, sourceSchema } from "./types";

export type ArticleEditorPayload = {
  title: string;
  description: string;
  directAnswer: string;
  primaryKeyword: string;
  keywords: string[];
  blocks: unknown;
  sources: unknown;
  claims: unknown;
};

export async function saveArticleRevision(
  creatorId: string,
  articleId: string,
  input: ArticleEditorPayload
): Promise<{ versionNumber: number; qualityScore: number; issues: string[] }> {
  const article = await prisma.seoArticle.findFirst({
    where: { id: articleId, creatorId, status: { in: ["DRAFT", "REVIEW", "PUBLISHED"] } },
  });
  if (!article) throw new Error("Article not found or archived.");
  const payload = articlePayloadSchema().safeParse(input);
  if (!payload.success) {
    const issue = payload.error.issues[0];
    throw new Error(`${issue?.path.join(".") || "article"}: ${issue?.message || "invalid article"}`);
  }
  const existing = await prisma.seoArticleVersion.findMany({
    orderBy: { createdAt: "desc" },
    take: 150,
    select: { blocksJson: true, directAnswer: true },
  });
  const existingContent = existing.map((row) => {
    try {
      return `${row.directAnswer}\n${articlePlainText(articleBlockSchema.array().parse(JSON.parse(row.blocksJson)))}`;
    } catch {
      return row.directAnswer;
    }
  });
  const quality = assessArticle(
    { ...payload.data, kind: article.kind === "COMPARISON" || article.kind === "THREAT_BRIEF" ? article.kind : "GUIDE" },
    {
      allowedSourceUrls: new Set(payload.data.sources.map((source) => source.url)),
      existingContent,
    }
  );
  const nextVersion = article.currentVersion + 1;
  await prisma.$transaction([
    prisma.seoArticleVersion.create({
      data: {
        articleId,
        versionNumber: nextVersion,
        title: payload.data.title,
        description: payload.data.description,
        directAnswer: payload.data.directAnswer,
        primaryKeyword: payload.data.primaryKeyword,
        keywordsJson: JSON.stringify(payload.data.keywords),
        blocksJson: JSON.stringify(payload.data.blocks),
        sourcesJson: JSON.stringify(payload.data.sources),
        claimsJson: JSON.stringify(payload.data.claims),
        qualityJson: JSON.stringify(quality),
        promptVersion: "manual-edit",
        contentHash: contentHash(JSON.stringify(payload.data)),
      },
    }),
    prisma.seoArticle.update({
      where: { id: articleId },
      data: {
        currentVersion: nextVersion,
        qualityScore: quality.score,
        status: article.status === "PUBLISHED" ? "PUBLISHED" : "REVIEW",
        lastReviewedAt: new Date(),
      },
    }),
    prisma.seoAuditEvent.create({
      data: {
        actorId: creatorId,
        articleId,
        action: "MANUAL_REVISION",
        detail: `version=${nextVersion}; quality=${quality.score}`,
      },
    }),
  ]);
  return { versionNumber: nextVersion, qualityScore: quality.score, issues: quality.issues };
}

export async function getAdminArticle(creatorId: string, articleId: string) {
  const article = await prisma.seoArticle.findFirst({
    where: { id: articleId, creatorId },
    include: {
      versions: {
        orderBy: { versionNumber: "desc" },
        take: 5,
      },
      placements: { orderBy: { createdAt: "desc" } },
    },
  });
  if (!article) return null;
  const current = article.versions.find((version) => version.versionNumber === article.currentVersion) ?? article.versions[0];
  if (!current) return { article, current: null };
  return {
    article,
    current: {
      ...current,
      keywords: parseJson(current.keywordsJson, articlePayloadSchema().shape.keywords, []),
      blocks: parseJson(current.blocksJson, articleBlockSchema.array(), []),
      sources: parseJson(current.sourcesJson, sourceSchema.array(), []),
      claims: parseJson(
        current.claimsJson,
        articlePayloadSchema().shape.claims,
        []
      ),
    },
  };
}
