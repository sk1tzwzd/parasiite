import { z } from "zod";

export const ARTICLE_KINDS = ["GUIDE", "COMPARISON", "THREAT_BRIEF"] as const;
export type ArticleKind = (typeof ARTICLE_KINDS)[number];

export const ARTICLE_STATUSES = ["DRAFT", "REVIEW", "PUBLISHED", "ARCHIVED"] as const;
export type ArticleStatus = (typeof ARTICLE_STATUSES)[number];

const inlineText = (max = 8_000) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine((value) => !value.includes("\u0000"), "Text contains an invalid null byte.");

export const articleBlockSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("heading"),
    level: z.union([z.literal(2), z.literal(3)]),
    text: inlineText(240),
  }),
  z.object({
    type: z.literal("paragraph"),
    text: inlineText(),
  }),
  z.object({
    type: z.literal("list"),
    ordered: z.boolean().default(false),
    items: z.array(inlineText(1_000)).min(2).max(20),
  }),
  z.object({
    type: z.literal("callout"),
    tone: z.enum(["info", "warning"]).default("info"),
    title: inlineText(160),
    text: inlineText(2_000),
  }),
  z.object({
    type: z.literal("table"),
    caption: inlineText(220).optional(),
    headers: z.array(inlineText(100)).min(2).max(6),
    rows: z.array(z.array(inlineText(700)).min(2).max(6)).min(1).max(30),
  }),
  z.object({
    type: z.literal("quote"),
    text: inlineText(2_000),
    attribution: inlineText(200).optional(),
  }),
]);

export type ArticleBlock = z.infer<typeof articleBlockSchema>;

const httpUrl = z
  .string()
  .url()
  .max(2_000)
  .refine((value) => /^https?:\/\//i.test(value), "Source URL must use http or https.");

export const sourceSchema = z.object({
  url: httpUrl,
  title: z.string().trim().min(1).max(300),
  publisher: z.string().trim().min(1).max(160),
  publishedAt: z.string().trim().max(80).optional(),
});

export type ArticleSource = z.infer<typeof sourceSchema>;

export const claimSchema = z.object({
  text: z.string().trim().min(8).max(600),
  sourceUrl: httpUrl,
});

export type ArticleClaim = z.infer<typeof claimSchema>;

function words(value: string): number {
  return value.trim().split(/\s+/).filter(Boolean).length;
}

export const generatedArticleSchema = z
  .object({
    title: z.string().trim().min(24).max(120),
    description: z.string().trim().min(70).max(240),
    directAnswer: z.string().trim().min(120).max(900),
    primaryKeyword: z.string().trim().min(3).max(100),
    keywords: z.array(z.string().trim().min(2).max(80)).min(3).max(12),
    kind: z.enum(ARTICLE_KINDS),
    blocks: z.array(articleBlockSchema).min(6).max(40),
    sources: z.array(sourceSchema).min(2).max(10),
    claims: z.array(claimSchema).min(2).max(20),
  })
  .superRefine((value, ctx) => {
    const answerWords = words(value.directAnswer);
    if (answerWords < 25 || answerWords > 150) {
      ctx.addIssue({
        code: "custom",
        path: ["directAnswer"],
        message: "Direct answer must be 25–150 words.",
      });
    }
    const headingCount = value.blocks.filter((block) => block.type === "heading").length;
    if (headingCount < 4) {
      ctx.addIssue({
        code: "custom",
        path: ["blocks"],
        message: "Include at least four question-led H2/H3 sections.",
      });
    }
    const sourceUrls = new Set(value.sources.map((source) => source.url));
    for (const claim of value.claims) {
      if (!sourceUrls.has(claim.sourceUrl)) {
        ctx.addIssue({
          code: "custom",
          path: ["claims"],
          message: "Every claim must cite one of the article sources.",
        });
      }
    }
  });

export type GeneratedArticle = z.infer<typeof generatedArticleSchema>;

export const qualityResultSchema = z.object({
  score: z.number().int().min(0).max(100),
  issues: z.array(z.string().max(400)).max(50),
  wordCount: z.number().int().min(0),
  headingCount: z.number().int().min(0),
  sourceCount: z.number().int().min(0),
  similarity: z.number().min(0).max(1),
});

export type QualityResult = z.infer<typeof qualityResultSchema>;

export const questionInputSchema = z.object({
  text: z.string().trim().min(12).max(500),
  language: z.string().trim().min(2).max(12).default("en"),
  region: z.string().trim().min(2).max(40).default("GLOBAL"),
  sourceUrl: httpUrl.optional(),
  sourceTitle: z.string().trim().max(300).optional(),
  sourceKind: z.enum(["MANUAL", "STACK_EXCHANGE", "HACKER_NEWS", "KEYWORD_PLANNER", "EDITORIAL_SEED"]).default("MANUAL"),
});

export const scheduleSettingsSchema = z
  .object({
    enabled: z.boolean(),
    timezone: z.string().trim().min(1).max(80),
    researchIntervalMinutes: z.coerce.number().int().min(360).max(10_080),
    dailyCandidateCap: z.coerce.number().int().min(0).max(10),
    dailyPublishCap: z.coerce.number().int().min(0).max(2),
    sourceQueryCap: z.coerce.number().int().min(0).max(8),
    aiDailyCallCap: z.coerce.number().int().min(0).max(50),
    publishWindowStartHour: z.coerce.number().int().min(0).max(23),
    publishWindowEndHour: z.coerce.number().int().min(0).max(23),
  })
  .superRefine((value, ctx) => {
    if (value.publishWindowEndHour <= value.publishWindowStartHour) {
      ctx.addIssue({
        code: "custom",
        path: ["publishWindowEndHour"],
        message: "Publish window must end after it starts.",
      });
    }
    try {
      new Intl.DateTimeFormat("en", { timeZone: value.timezone }).format(new Date());
    } catch {
      ctx.addIssue({ code: "custom", path: ["timezone"], message: "Unknown IANA timezone." });
    }
  });

export type ScheduleSettings = z.infer<typeof scheduleSettingsSchema>;

export function parseJson<T>(raw: string | null | undefined, schema: z.ZodType<T>, fallback: T): T {
  if (!raw) return fallback;
  try {
    return schema.parse(JSON.parse(raw));
  } catch {
    return fallback;
  }
}

export function articlePayloadSchema() {
  return z.object({
    title: z.string().trim().min(24).max(120),
    description: z.string().trim().min(70).max(240),
    directAnswer: z.string().trim().min(120).max(900),
    primaryKeyword: z.string().trim().min(3).max(100),
    keywords: z.array(z.string().trim().min(2).max(80)).min(1).max(12),
    blocks: z.array(articleBlockSchema).min(6).max(40),
    sources: z.array(sourceSchema).min(2).max(10),
    claims: z.array(claimSchema).min(0).max(20),
  });
}
