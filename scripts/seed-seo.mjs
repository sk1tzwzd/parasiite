import { readFileSync } from "node:fs";
import path from "node:path";
import { register } from "node:module";
import { PrismaClient } from "@prisma/client";

register(new URL("./ts-alias-loader.mjs", import.meta.url));

const { generatedArticleSchema } = await import("../src/lib/seo/types.ts");
const { assessArticle } = await import("../src/lib/seo/quality.ts");
const { fingerprint, slugify, contentHash } = await import("../src/lib/seo/text.ts");

const prisma = new PrismaClient();

const files = [
  "best-cybersecurity-suite.json",
  "ai-models-cyber-threats.json",
  "current-cyber-threats.json",
];

async function main() {
  const admin = await prisma.user.findFirst({
    where: { role: "ADMIN" },
    orderBy: { createdAt: "asc" },
    select: { id: true, email: true },
  });
  if (!admin) throw new Error("No admin user exists. Run npm run seed first.");

  await prisma.seoSchedule.upsert({
    where: { userId: admin.id },
    create: { userId: admin.id },
    update: {},
  });

  for (const file of files) {
    const raw = JSON.parse(readFileSync(path.join(process.cwd(), "content", "seo", file), "utf8"));
    const parsed = generatedArticleSchema.safeParse(raw);
    if (!parsed.success) {
      throw new Error(`${file}: ${parsed.error.issues.map((issue) => `${issue.path.join(".")} ${issue.message}`).join("; ")}`);
    }
    const draft = parsed.data;
    const slug = slugify(draft.title);
    const existing = await prisma.seoArticle.findUnique({ where: { slug }, select: { id: true, status: true } });
    if (existing) {
      console.log(`[seed-seo] ${slug} already exists (${existing.status}) — left untouched`);
      continue;
    }
    const existingVersions = await prisma.seoArticleVersion.findMany({
      orderBy: { createdAt: "desc" },
      take: 150,
      select: { blocksJson: true, directAnswer: true },
    });
    const existingContent = existingVersions.map((version) => version.directAnswer);
    const quality = assessArticle(draft, {
      allowedSourceUrls: new Set(draft.sources.map((source) => source.url)),
      existingContent,
    });
    const article = await prisma.seoArticle.create({
      data: {
        creatorId: admin.id,
        slug,
        kind: draft.kind,
        language: "en",
        region: "GLOBAL",
        status: "REVIEW",
        currentVersion: 1,
        qualityScore: quality.score,
        versions: {
          create: {
            versionNumber: 1,
            title: draft.title,
            description: draft.description,
            directAnswer: draft.directAnswer,
            primaryKeyword: draft.primaryKeyword,
            keywordsJson: JSON.stringify(draft.keywords),
            blocksJson: JSON.stringify(draft.blocks),
            sourcesJson: JSON.stringify(draft.sources),
            claimsJson: JSON.stringify(draft.claims),
            qualityJson: JSON.stringify(quality),
            model: "editorial-launch-seed",
            promptVersion: "launch-2026-12-1",
            contentHash: contentHash(JSON.stringify(draft)),
          },
        },
      },
    });
    const questionFingerprint = fingerprint(draft.primaryKeyword);
    await prisma.seoQuestion.upsert({
      where: {
        creatorId_fingerprint_language_region: {
          creatorId: admin.id,
          fingerprint: questionFingerprint,
          language: "en",
          region: "GLOBAL",
        },
      },
      create: {
        creatorId: admin.id,
        text: draft.primaryKeyword,
        fingerprint: questionFingerprint,
        language: "en",
        region: "GLOBAL",
        sourceKind: "EDITORIAL_SEED",
        sourceTitle: "Launch editorial review",
        score: 90,
        status: "USED",
        articleId: article.id,
      },
      update: { status: "USED", articleId: article.id },
    });
    await prisma.seoAuditEvent.create({
      data: {
        actorId: admin.id,
        articleId: article.id,
        action: "SEEDED_REVIEW",
        detail: `quality=${quality.score}; words=${quality.wordCount}; issues=${quality.issues.length}`,
      },
    });
    console.log(`[seed-seo] created ${slug} as REVIEW — quality ${quality.score}/100, ${quality.wordCount} words`);
  }
  console.log(`[seed-seo] admin ${admin.email}; automation remains paused until enabled in /app/admin/seo`);
}

main()
  .catch((error) => {
    console.error("[seed-seo]", error.message || error);
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
