import type { MetadataRoute } from "next";
import { publishedArticleEntries } from "@/lib/seo/public";
import { SITE_URL } from "@/lib/site";

export const dynamic = "force-dynamic";

export default async function sitemap(): Promise<MetadataRoute.Sitemap> {
  const articles = await publishedArticleEntries().catch(() => []);
  const homeUpdated = articles[0]?.updatedAt;
  return [
    {
      url: SITE_URL,
      lastModified: homeUpdated ?? new Date("2026-12-04T00:00:00Z"),
      changeFrequency: "weekly",
      priority: 1,
    },
    {
      url: `${SITE_URL}/blog`,
      ...(articles[0] ? { lastModified: articles[0].updatedAt } : {}),
      changeFrequency: "daily",
      priority: 0.9,
    },
    ...articles.map((article) => ({
      url: `${SITE_URL}/blog/${article.slug}`,
      lastModified: article.updatedAt,
      changeFrequency: "weekly" as const,
      priority: article.publishedAt.getTime() > Date.now() - 30 * 86_400_000 ? 0.8 : 0.65,
    })),
    {
      url: `${SITE_URL}/docs`,
      lastModified: new Date("2026-12-04T00:00:00Z"),
      changeFrequency: "weekly",
      priority: 0.7,
    },
    {
      url: `${SITE_URL}/login`,
      lastModified: new Date("2026-12-04T00:00:00Z"),
      changeFrequency: "monthly",
      priority: 0.3,
    },
  ];
}
