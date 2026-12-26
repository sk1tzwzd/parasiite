import assert from "node:assert/strict";
import { readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { register } from "node:module";

register(new URL("./ts-alias-loader.mjs", import.meta.url));

const dbPath = path.join(tmpdir(), "opencode", `parasiite-seo-fixture-${process.pid}-${Date.now()}.db`);
process.env.DATABASE_URL = `file:${dbPath.replaceAll("\\", "/")}`;

const { parseCsvRows, parseKeywordPlannerCsv, parseVolume } = await import("../src/lib/seo/keywords.ts");
const { parseHackerNewsQuestions, parseStackExchangeQuestions } = await import("../src/lib/seo/question-sources.ts");
const { questionClusterKey, questionScore } = await import("../src/lib/seo/questions.ts");
const { generatedArticleSchema } = await import("../src/lib/seo/types.ts");
const { assessArticle, canAutoPublish } = await import("../src/lib/seo/quality.ts");
const { articleWordCount, jaccardSimilarity, slugify } = await import("../src/lib/seo/text.ts");
const { localDayStartUtc, nextPublishSlot, zonedTimeToUtc } = await import("../src/lib/seo/time.ts");
const { serializeJsonLd } = await import("../src/lib/seo/json-ld.ts");
const { articleJsonLd, articleBreadcrumbJsonLd } = await import("../src/lib/seo/schema.ts");

// ---- Pure Keyword Planner parsing -------------------------------------------------
assert.deepEqual(parseCsvRows('"a,b",c\n"x""y",z\n'), [["a,b", "c"], ['x"y', "z"]]);
assert.deepEqual(parseVolume("1.2K"), { exact: 1200, range: "1.2K" });
assert.deepEqual(parseVolume("10K – 100K"), { range: "10K – 100K" });
assert.equal(parseVolume("1,200").exact, 1200);
const plannerCsv = [
  '"Keyword Stats 2026-12-04"',
  '"Currency","USD"',
  '"Keyword","Currency","Avg. monthly searches","Competition","Competition (indexed value)","Top of page bid (low range)"',
  '"what is the best cyber security suite","USD","1.2K","HIGH","78","1.25"',
  '"how worried should I be about AI models","USD","10 – 100","LOW","7","0.40"',
].join("\n");
const parsedPlanner = parseKeywordPlannerCsv(plannerCsv);
assert.equal(parsedPlanner.errors.length, 0);
assert.equal(parsedPlanner.rows.length, 2);
assert.equal(parsedPlanner.rows[0].avgMonthlySearches, 1200);
assert.equal(parsedPlanner.rows[0].competition, "HIGH");
assert.equal(parsedPlanner.rows[1].avgMonthlySearches, undefined);
assert.equal(parsedPlanner.rows[1].volumeRange, "10 – 100");

// ---- Public Q&A adapters ---------------------------------------------------------
const stack = parseStackExchangeQuestions({
  items: [
    { title: "How should a small business plan incident response?", link: "https://security.stackexchange.com/q/1", score: 12, answer_count: 3, creation_date: 1_800_000_000 },
    { title: "Not a question", link: "https://security.stackexchange.com/q/2", score: 1, answer_count: 0 },
  ],
});
assert.equal(stack.length, 1);
assert.equal(stack[0].sourceKind, "STACK_EXCHANGE");
const hn = parseHackerNewsQuestions({
  hits: [
    { title: "What is the best way to inventory exposed AI services?", objectID: "99", points: 20, num_comments: 8, created_at: "2026-12-01T00:00:00Z" },
  ],
});
assert.equal(hn.length, 1);
assert.equal(hn[0].sourceUrl, "https://news.ycombinator.com/item?id=99");
assert.ok(questionScore("What is the best cybersecurity suite?", 20) > questionScore("Which security podcast should I watch?", 20));
assert.equal(questionClusterKey("What is the best cyber security suite?"), "best-cyber-security-suite");
assert.equal(questionClusterKey("What is the best cyber security suite?"), questionClusterKey("best cyber security suite"));

// ---- Time zones, DST and publishing windows -------------------------------------
assert.equal(zonedTimeToUtc(2026, 12, 4, 9, "Europe/London").toISOString(), "2026-12-04T09:00:00.000Z");
assert.equal(zonedTimeToUtc(2026, 7, 1, 9, "Europe/London").toISOString(), "2026-07-01T08:00:00.000Z");
assert.equal(localDayStartUtc(new Date("2026-12-04T12:00:00Z"), "Europe/London").toISOString(), "2026-12-04T00:00:00.000Z");
assert.equal(localDayStartUtc(new Date("2026-07-01T12:00:00Z"), "Europe/London").toISOString(), "2026-06-30T23:00:00.000Z");
const late = new Date("2026-12-04T20:00:00Z"); // 20:00 London, after an 18:00 window
const next = nextPublishSlot(late, "Europe/London", 9, 18);
assert.equal(next.toISOString(), "2026-12-05T09:00:00.000Z");
assert.equal(slugify("What is the best cyber suite?"), "what-is-the-best-cyber-suite");

// ---- Launch content is schema-valid and passes quality gates ----------------------
const seedFiles = ["best-cybersecurity-suite.json", "ai-models-cyber-threats.json", "current-cyber-threats.json"];
for (const file of seedFiles) {
  const raw = JSON.parse(readFileSync(path.join(process.cwd(), "content", "seo", file), "utf8"));
  const parsed = generatedArticleSchema.parse(raw);
  const quality = assessArticle(parsed, {
    allowedSourceUrls: new Set(parsed.sources.map((source) => source.url)),
    existingContent: [],
  });
  assert.ok(quality.score >= 82, `${file} quality ${quality.score}: ${quality.issues.join("; ")}`);
  assert.ok(quality.wordCount >= 650, `${file} word count ${quality.wordCount}`);
  assert.ok(canAutoPublish(quality), `${file} should be auto-publish eligible`);
  assert.ok(articleWordCount(parsed.blocks, parsed.directAnswer) > 0);
}
const similarA = "The best security suite depends on the job and evidence required. Check identity and endpoint coverage first.";
assert.ok(jaccardSimilarity(similarA, similarA) === 1);

// ---- JSON-LD schema is visible-content-shaped and cannot close its script tag ------
const schemaArticle = {
  id: "article-1",
  slug: "fixture-security-guide",
  kind: "GUIDE",
  language: "en",
  region: "GLOBAL",
  publishedAt: new Date("2026-12-04T10:00:00Z"),
  updatedAt: new Date("2026-12-04T12:00:00Z"),
  qualityScore: 90,
  title: "Fixture security guide",
  description: "Fixture description for structured data validation.",
  directAnswer: "Fixture answer.",
  primaryKeyword: "fixture security guide",
  keywords: ["fixture security"],
  blocks: [],
  sources: [{ url: "https://www.nist.gov/cyberframework", title: "CSF", publisher: "NIST" }],
  versionCreatedAt: new Date("2026-12-04T12:00:00Z"),
};
const articleLd = articleJsonLd(schemaArticle);
assert.equal(articleLd["@type"], "BlogPosting");
assert.equal(articleLd.dateModified, "2026-12-04T12:00:00.000Z");
assert.match(articleLd.image[0], /\/blog\/fixture-security-guide\/og$/);
assert.equal(articleLd.citation.length, 1);
assert.equal(articleBreadcrumbJsonLd(schemaArticle)["@type"], "BreadcrumbList");
const escaped = serializeJsonLd({ text: '</script><script>alert("x")</script>' });
assert.ok(!escaped.includes("</script>"));
assert.equal(JSON.parse(escaped).text, '</script><script>alert("x")</script>');

// ---- Temporary DB publication lifecycle -----------------------------------------
const { prisma } = await import("../src/lib/db.ts");

const migration = readFileSync(new URL("../prisma/migrations/20261204150000_seo_content/migration.sql", import.meta.url), "utf8")
  .replace(/--[^\r\n]*/g, "");
for (const statement of migration.split(";").map((part) => part.trim()).filter(Boolean)) {
  await prisma.$executeRawUnsafe(statement);
}

const { publishArticle, publishNextReviewed } = await import("../src/lib/seo/publish.ts");
const { updateSeoSchedule, ensureSeoSchedule } = await import("../src/lib/seo/schedule.ts");

const qualityJson = JSON.stringify({ score: 94, issues: [], wordCount: 900, headingCount: 6, sourceCount: 3, similarity: 0.1 });
const sourcesJson = JSON.stringify([
  { url: "https://www.nist.gov/cyberframework", title: "CSF", publisher: "NIST" },
  { url: "https://owasp.org/www-project-top-ten/", title: "Top 10", publisher: "OWASP" },
  { url: "https://www.cisa.gov/securebydesign", title: "Secure by Design", publisher: "CISA" },
]);

async function fixtureArticle(slug, status, score) {
  return prisma.seoArticle.create({
    data: {
      creatorId: "fixture-admin",
      slug,
      kind: "GUIDE",
      status,
      currentVersion: 1,
      qualityScore: score,
      versions: {
        create: {
          versionNumber: 1,
          title: "A sufficiently descriptive fixture article title",
          description: "A fixture description that is long enough to represent a real article page without pretending to be production content.",
          directAnswer: "A fixture direct answer used only to test publication state transitions and source-count gates.",
          primaryKeyword: "fixture security question",
          sourcesJson,
          qualityJson: score >= 60 ? qualityJson : JSON.stringify({ score, issues: [], wordCount: 500, headingCount: 3, sourceCount: 2, similarity: 0 }),
          contentHash: `fixture-${slug}`,
        },
      },
    },
  });
}

const first = await fixtureArticle("fixture-good", "REVIEW", 94);
const second = await fixtureArticle("fixture-second", "REVIEW", 90);
const weak = await fixtureArticle("fixture-weak", "REVIEW", 45);

const publishOne = await publishNextReviewed("fixture-admin", { timezone: "UTC", dailyCap: 1, now: new Date("2026-12-04T12:00:00Z") });
assert.equal(publishOne.published.length, 1);
assert.equal(publishOne.published[0].id, first.id);
assert.equal((await prisma.seoArticle.findUnique({ where: { id: first.id } })).status, "PUBLISHED");
const capReached = await publishNextReviewed("fixture-admin", { timezone: "UTC", dailyCap: 1, now: new Date("2026-12-04T13:00:00Z") });
assert.equal(capReached.published.length, 0);
const weakManual = await publishArticle("fixture-admin", weak.id);
assert.equal(weakManual.published, false);
assert.match(weakManual.reason ?? "", /below the manual publish floor/);
const manualSecond = await publishArticle("fixture-admin", second.id);
assert.equal(manualSecond.published, true);

const enabled = await updateSeoSchedule("fixture-admin", {
  enabled: true,
  timezone: "Europe/London",
  researchIntervalMinutes: 720,
  dailyCandidateCap: 10,
  dailyPublishCap: 1,
  sourceQueryCap: 4,
  aiDailyCallCap: 20,
  publishWindowStartHour: 9,
  publishWindowEndHour: 18,
}, new Date("2026-12-04T08:00:00Z"));
assert.ok(enabled.nextResearchAt);
assert.ok(enabled.nextPublishAt);
const disabled = await updateSeoSchedule("fixture-admin", {
  enabled: false,
  timezone: "Europe/London",
  researchIntervalMinutes: 720,
  dailyCandidateCap: 10,
  dailyPublishCap: 1,
  sourceQueryCap: 4,
  aiDailyCallCap: 20,
  publishWindowStartHour: 9,
  publishWindowEndHour: 18,
}, new Date("2026-12-04T08:00:00Z"));
assert.equal(disabled.nextResearchAt, null);
assert.equal(disabled.nextPublishAt, null);
assert.ok(await ensureSeoSchedule("fixture-admin"));

// Atomic due-claim: a second worker at the same instant cannot claim the same
// research slot. Source generation is disabled so this test stays offline.
await updateSeoSchedule("fixture-admin", {
  enabled: true,
  timezone: "UTC",
  researchIntervalMinutes: 720,
  dailyCandidateCap: 0,
  dailyPublishCap: 0,
  sourceQueryCap: 0,
  aiDailyCallCap: 0,
  publishWindowStartHour: 9,
  publishWindowEndHour: 18,
}, new Date("2026-12-04T08:00:00Z"));
await prisma.seoSchedule.update({
  where: { userId: "fixture-admin" },
  data: { nextResearchAt: new Date("2026-12-04T07:00:00Z"), nextPublishAt: new Date("2026-12-05T09:00:00Z") },
});
const { runDueSeoAutomation } = await import("../src/lib/seo/automation.ts");
const claimNow = new Date("2026-12-04T12:00:00Z");
const claimed = await runDueSeoAutomation(claimNow);
assert.equal(claimed.research, 1);
const replay = await runDueSeoAutomation(claimNow);
assert.equal(replay.research, 0);
await new Promise((resolve) => setTimeout(resolve, 150));
const claimedSchedule = await prisma.seoSchedule.findUniqueOrThrow({ where: { userId: "fixture-admin" } });
assert.ok(claimedSchedule.nextResearchAt > claimNow);
assert.equal(claimedSchedule.lastResearchAt?.toISOString(), claimNow.toISOString());

console.log("SEO fixture checks passed (no live API, AI, or production DB)");
await prisma.$disconnect();
for (const suffix of ["", "-journal", "-wal", "-shm"]) rmSync(`${dbPath}${suffix}`, { force: true });
