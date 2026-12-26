import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { ensureSeoSchedule } from "@/lib/seo/schedule";

export const dynamic = "force-dynamic";

export async function GET() {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;

  const schedule = await ensureSeoSchedule(admin.userId);
  const [questions, articles, placements, runs, articleGroups, evidenceCount, keywordCount] = await Promise.all([
    prisma.seoQuestion.findMany({
      where: { creatorId: admin.userId },
      orderBy: [{ status: "asc" }, { score: "desc" }, { firstSeenAt: "desc" }],
      take: 40,
      select: {
        id: true, text: true, status: true, score: true, sourceKind: true, sourceUrl: true,
        sourceTitle: true, firstSeenAt: true, notes: true, region: true, language: true,
      },
    }),
    prisma.seoArticle.findMany({
      where: { creatorId: admin.userId },
      orderBy: { createdAt: "desc" },
      take: 40,
      select: {
        id: true, slug: true, kind: true, status: true, qualityScore: true, currentVersion: true,
        autoPublished: true, publishedAt: true, createdAt: true,
        versions: {
          orderBy: { versionNumber: "desc" },
          take: 1,
          select: { title: true, description: true },
        },
        placements: { select: { id: true, platform: true, status: true } },
      },
    }),
    prisma.seoPlacement.findMany({
      where: { creatorId: admin.userId },
      orderBy: { createdAt: "desc" },
      take: 30,
      include: { article: { select: { slug: true } } },
    }),
    prisma.seoRun.findMany({
      where: { creatorId: admin.userId },
      orderBy: { startedAt: "desc" },
      take: 10,
    }),
    prisma.seoArticle.groupBy({
      by: ["status"],
      where: { creatorId: admin.userId },
      _count: { _all: true },
    }),
    prisma.seoEvidenceSource.count({ where: { status: "READY" } }),
    prisma.seoKeywordMetric.count({ where: { creatorId: admin.userId } }),
  ]);

  return NextResponse.json({
    schedule,
    questions: questions.map((question) => ({ ...question, observedAt: question.firstSeenAt })),
    articles: articles.map((article) => ({
      ...article,
      title: article.versions[0]?.title ?? "Untitled draft",
      description: article.versions[0]?.description ?? "",
      versions: undefined,
    })),
    placements,
    runs,
    stats: {
      articles: Object.fromEntries(articleGroups.map((group) => [group.status, group._count._all])),
      queuedQuestions: questions.filter((question) => question.status === "QUEUED").length,
      evidenceSources: evidenceCount,
      keywordMetrics: keywordCount,
    },
  });
}
