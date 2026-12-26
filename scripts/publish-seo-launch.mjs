import { register } from "node:module";
import { PrismaClient } from "@prisma/client";

register(new URL("./ts-alias-loader.mjs", import.meta.url));

const { publishArticle } = await import("../src/lib/seo/publish.ts");
const prisma = new PrismaClient();

const launchSlugs = [
  "what-is-the-best-cybersecurity-suite-right-now-a-use-case-guide",
  "how-worried-should-you-be-about-ai-models-and-cyber-threats",
  "current-cybersecurity-threats-what-to-prioritise-right-now",
];

async function main() {
  const admin = await prisma.user.findFirst({
    where: { role: "ADMIN" },
    orderBy: { createdAt: "asc" },
    select: { id: true, email: true },
  });
  if (!admin) throw new Error("No admin user exists. Run npm run seed and npm run seed:seo first.");
  for (const slug of launchSlugs) {
    const article = await prisma.seoArticle.findUnique({ where: { slug }, select: { id: true, status: true } });
    if (!article) {
      console.log(`[publish-seo] missing ${slug}; run npm run seed:seo first`);
      continue;
    }
    if (article.status === "PUBLISHED") {
      console.log(`[publish-seo] ${slug} is already published`);
      continue;
    }
    const result = await publishArticle(admin.id, article.id);
    console.log(`[publish-seo] ${slug}: ${result.published ? "published" : result.reason}`);
  }
}

main()
  .catch((error) => {
    console.error("[publish-seo]", error.message || error);
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
