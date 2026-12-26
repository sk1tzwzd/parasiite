import { notFound } from "next/navigation";
import { requireHiddenAdmin } from "@/lib/auth/guards";
import { getAdminArticle } from "@/lib/seo/editor";
import { ArticleEditor } from "@/components/ArticleEditor";

export default async function EditorialArticlePage({ params }: { params: Promise<{ id: string }> }) {
  const admin = await requireHiddenAdmin();
  const { id } = await params;
  const result = await getAdminArticle(admin.userId, id);
  if (!result || !result.current) notFound();
  const { article, current } = result;
  return (
    <ArticleEditor
      article={{
        id: article.id,
        slug: article.slug,
        kind: article.kind,
        status: article.status,
        qualityScore: article.qualityScore,
        currentVersion: article.currentVersion,
        publishedAt: article.publishedAt?.toISOString() ?? null,
      }}
      current={{
        versionNumber: current.versionNumber,
        title: current.title,
        description: current.description,
        directAnswer: current.directAnswer,
        primaryKeyword: current.primaryKeyword,
        keywords: current.keywords,
        blocksJson: JSON.stringify(current.blocks, null, 2),
        sourcesJson: JSON.stringify(current.sources, null, 2),
        claimsJson: JSON.stringify(current.claims, null, 2),
        qualityJson: current.qualityJson,
      }}
      placements={article.placements.map((placement) => ({
        id: placement.id,
        platform: placement.platform,
        status: placement.status,
        placementUrl: placement.placementUrl,
      }))}
    />
  );
}
