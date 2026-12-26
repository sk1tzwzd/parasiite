import { z } from "zod";
import { prisma } from "@/lib/db";
import {
  articleBlockSchema,
  parseJson,
  sourceSchema,
  type ArticleBlock,
  type ArticleKind,
  type ArticleSource,
} from "./types";

export type PublicArticle = {
  id: string;
  slug: string;
  kind: ArticleKind;
  language: string;
  region: string;
  publishedAt: Date;
  updatedAt: Date;
  qualityScore: number;
  title: string;
  description: string;
  directAnswer: string;
  primaryKeyword: string;
  keywords: string[];
  blocks: ArticleBlock[];
  sources: ArticleSource[];
  versionCreatedAt: Date;
};

function mapArticle(row: {
  id: string;
  slug: string;
  kind: string;
  language: string;
  region: string;
  publishedAt: Date | null;
  updatedAt: Date;
  qualityScore: number;
  currentVersion: number;
  versions: Array<{
    title: string;
    description: string;
    directAnswer: string;
    primaryKeyword: string;
    keywordsJson: string;
    blocksJson: string;
    sourcesJson: string;
    createdAt: Date;
    versionNumber: number;
  }>;
}): PublicArticle | null {
  if (!row.publishedAt) return null;
  const version = row.versions.find((item) => item.versionNumber === row.currentVersion) ?? row.versions[0];
  if (!version) return null;
  const kind: ArticleKind =
    row.kind === "COMPARISON" || row.kind === "THREAT_BRIEF" ? row.kind : "GUIDE";
  return {
    id: row.id,
    slug: row.slug,
    kind,
    language: row.language,
    region: row.region,
    publishedAt: row.publishedAt,
    updatedAt: version.createdAt > row.publishedAt ? version.createdAt : row.publishedAt,
    qualityScore: row.qualityScore,
    title: version.title,
    description: version.description,
    directAnswer: version.directAnswer,
    primaryKeyword: version.primaryKeyword,
    keywords: parseJson(version.keywordsJson, z.array(z.string()), []),
    blocks: parseJson(version.blocksJson, articleBlockSchema.array(), []),
    sources: parseJson(version.sourcesJson, sourceSchema.array(), []),
    versionCreatedAt: version.createdAt,
  };
}

const articleSelect = {
  id: true,
  slug: true,
  kind: true,
  language: true,
  region: true,
  publishedAt: true,
  updatedAt: true,
  qualityScore: true,
  currentVersion: true,
  versions: {
    orderBy: { versionNumber: "desc" as const },
    take: 1,
    select: {
      title: true,
      description: true,
      directAnswer: true,
      primaryKeyword: true,
      keywordsJson: true,
      blocksJson: true,
      sourcesJson: true,
      createdAt: true,
      versionNumber: true,
    },
  },
};

export async function listPublishedArticles(limit = 50): Promise<PublicArticle[]> {
  const now = new Date();
  const rows = await prisma.seoArticle.findMany({
    where: { status: "PUBLISHED", publishedAt: { lte: now } },
    orderBy: { publishedAt: "desc" },
    take: Math.max(1, Math.min(limit, 100)),
    select: articleSelect,
  });
  return rows.map(mapArticle).filter((article): article is PublicArticle => Boolean(article));
}

export async function getPublishedArticle(slug: string): Promise<PublicArticle | null> {
  const row = await prisma.seoArticle.findFirst({
    where: { slug, status: "PUBLISHED", publishedAt: { lte: new Date() } },
    select: articleSelect,
  });
  return row ? mapArticle(row) : null;
}

export async function getRelatedArticles(article: PublicArticle, limit = 3): Promise<PublicArticle[]> {
  const now = new Date();
  const rows = await prisma.seoArticle.findMany({
    where: {
      status: "PUBLISHED",
      publishedAt: { lte: now },
      id: { not: article.id },
      OR: [{ kind: article.kind }, { language: article.language }],
    },
    orderBy: { publishedAt: "desc" },
    take: Math.max(1, Math.min(limit, 6)),
    select: articleSelect,
  });
  return rows.map(mapArticle).filter((item): item is PublicArticle => Boolean(item));
}

export async function publishedArticleEntries(): Promise<
  Array<{ slug: string; updatedAt: Date; publishedAt: Date }>
> {
  const rows = await prisma.seoArticle.findMany({
    where: { status: "PUBLISHED", publishedAt: { lte: new Date() } },
    orderBy: { publishedAt: "desc" },
    select: { slug: true, updatedAt: true, publishedAt: true },
  });
  return rows.flatMap((row) =>
    row.publishedAt ? [{ slug: row.slug, updatedAt: row.updatedAt, publishedAt: row.publishedAt }] : []
  );
}
