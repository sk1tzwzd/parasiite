import { prisma } from "@/lib/db";
import { SITE_URL } from "@/lib/site";
import { parseJson, sourceSchema } from "./types";

function platformKey(value: string): string {
  return value.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "offsite";
}

function safePlatform(value: string): string {
  return value.trim().replace(/[^\w .&+-]/g, "").replace(/\s+/g, " ").slice(0, 80);
}

export function buildDistributionPack(input: {
  title: string;
  description: string;
  directAnswer: string;
  sourcesJson: string;
  slug: string;
  platform: string;
}): string {
  const platform = safePlatform(input.platform) || "Off-site publication";
  const campaign = platformKey(input.platform);
  const canonical = `${SITE_URL}/blog/${input.slug}`;
  const tracked = `${canonical}?utm_source=${encodeURIComponent(campaign)}&utm_medium=referral&utm_campaign=field-notes`;
  const sources = parseJson(input.sourcesJson, sourceSchema.array(), []);
  return [
    `# Off-site editorial pack: ${input.title}`,
    "",
    `Platform: ${platform}`,
    `Status: manual placement — nothing is posted automatically.`,
    "",
    "## Editorial angle",
    "Write a platform-specific piece for this publication's audience. Do not repost the owned article word-for-word; the",
    "host should get a genuinely original angle, and readers should get a reason to follow the source citation.",
    "",
    "Suggested angle:",
    `> ${input.description}`,
    "",
    "## Opening fact set (verify before publishing)",
    `> ${input.directAnswer}`,
    "",
    "## Source / canonical link",
    `- Original article: ${canonical}`,
    `- Tracked referral: ${tracked}`,
    "- Use a natural link with no exact-match anchor repeated across placements.",
    "- If the placement is paid or sponsored, qualify the link with rel=\"sponsored\" (or the platform's paid-link setting).",
    "",
    "## Source packet for the host editor",
    ...sources.map((source) => `- ${source.publisher}: ${source.url}`),
    "",
    "## Suggested structure",
    "1. A specific problem the host audience already cares about.",
    "2. One concrete example or checklist they can use today.",
    "3. What to verify before choosing a tool or vendor.",
    "4. A disclosure that PARASIITE is the author's product, followed by the natural source link.",
    "",
    "## Disclosure block",
    "> This article was prepared by PARASIITE, an authorised security-testing product. Product links are disclosed.",
    "",
    "## Backlink quality checklist",
    "- Relevant category/topic on the host site.",
    "- Original copy, not a duplicated or lightly spun version.",
    "- Author/editor and commercial relationship are clear.",
    "- One contextual source link; no sitewide footer links or link networks.",
    "- No review/rating markup unless a real reviewer and real evidence exist.",
    "- Canonical on the host article is the host's URL unless the host requests syndication handling.",
  ].join("\n");
}

export async function createDistributionPack(
  creatorId: string,
  articleId: string,
  platform: string
): Promise<{ id: string; draftText: string }> {
  const article = await prisma.seoArticle.findFirst({
    where: { id: articleId, creatorId, status: { in: ["REVIEW", "PUBLISHED"] } },
  });
  if (!article || !article.currentVersion) throw new Error("Article is not available for distribution.");
  const version = await prisma.seoArticleVersion.findUnique({
    where: { articleId_versionNumber: { articleId, versionNumber: article.currentVersion } },
  });
  if (!version) throw new Error("Article version is missing.");
  const cleanPlatform = safePlatform(platform);
  if (cleanPlatform.length < 2) throw new Error("Enter a valid platform name.");
  const draftText = buildDistributionPack({
    title: version.title,
    description: version.description,
    directAnswer: version.directAnswer,
    sourcesJson: version.sourcesJson,
    slug: article.slug,
    platform: cleanPlatform,
  });
  const placement = await prisma.seoPlacement.create({
    data: {
      articleId,
      creatorId,
      platform: cleanPlatform,
      utmCampaign: platformKey(cleanPlatform),
      draftText,
      status: "DRAFT",
    },
    select: { id: true, draftText: true },
  });
  await prisma.seoAuditEvent.create({
    data: { actorId: creatorId, articleId, action: "DISTRIBUTION_PACK_CREATED", detail: cleanPlatform },
  });
  return placement;
}
