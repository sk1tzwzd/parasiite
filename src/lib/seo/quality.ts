import {
  articlePlainText,
  articleWordCount,
  jaccardSimilarity,
  words,
} from "./text";
import type { GeneratedArticle, QualityResult } from "./types";

const TEMPLATE_PHRASES = [
  "in today's fast-paced",
  "ever-evolving landscape",
  "as an ai",
  "it is important to note that",
  "at the end of the day",
  "unlock the power",
  "delve into",
  "game-changer",
];

export const AUTO_PUBLISH_MIN_SCORE = 82;

export function assessArticle(
  draft: GeneratedArticle,
  options: {
    allowedSourceUrls: Set<string>;
    existingContent: string[];
  }
): QualityResult {
  const issues: string[] = [];
  let score = 100;
  const text = `${draft.title}\n${draft.description}\n${draft.directAnswer}\n${articlePlainText(draft.blocks)}`;
  const totalWords = articleWordCount(draft.blocks, draft.directAnswer);
  const headings = draft.blocks.filter((block) => block.type === "heading").length;

  const deduct = (amount: number, issue: string) => {
    score -= amount;
    issues.push(issue);
  };

  if (totalWords < 650) deduct(18, "Article is shorter than 650 words.");
  else if (totalWords < 850) deduct(6, "Article is on the short side for a competitive explainer.");

  if (headings < 4) deduct(14, "Article needs at least four meaningful question-led sections.");
  if (draft.sources.length < 3) deduct(10, "Use at least three independent evidence sources.");
  if (draft.claims.length < 2) deduct(12, "At least two factual claims must map to citations.");

  for (const source of draft.sources) {
    if (!options.allowedSourceUrls.has(source.url)) {
      deduct(8, `Source was not present in the fetched evidence packet: ${source.url}`);
    }
  }

  const answerWords = words(draft.directAnswer);
  if (answerWords < 25 || answerWords > 150) {
    deduct(12, "The direct answer should resolve the question in 25–150 words.");
  }

  const keywordCount = (
    text.toLowerCase().match(new RegExp(escapeRegExp(draft.primaryKeyword.toLowerCase()), "g")) ?? []
  ).length;
  if (keywordCount === 0) deduct(10, "Primary question phrase is not stated naturally in the article.");
  if (keywordCount > 16) deduct(7, "Primary phrase may be over-repeated; reduce keyword stuffing.");

  if (draft.kind === "COMPARISON" && !draft.blocks.some((block) => block.type === "table")) {
    deduct(8, "Comparison articles need a visible comparison table.");
  }

  if (draft.kind === "THREAT_BRIEF" && !draft.sources.some((source) => /cisa\.gov|ncsc\.gov|nist\.gov/i.test(source.url))) {
    deduct(8, "Threat briefs need at least one government or standards-body source.");
  }

  const lower = text.toLowerCase();
  for (const phrase of TEMPLATE_PHRASES) {
    if (lower.includes(phrase)) deduct(2, `Generic template phrase: “${phrase}”.`);
  }

  if (/\b(we|i) (tested|benchmarked|measured)\b/i.test(text)) {
    deduct(3, "Only claim hands-on testing if the evidence actually records it.");
  }

  if (/(as of|right now|currently)/i.test(text) && draft.sources.length < 3) {
    deduct(5, "Time-sensitive claims need stronger citation coverage.");
  }

  let similarity = 0;
  for (const existing of options.existingContent.slice(0, 500)) {
    similarity = Math.max(similarity, jaccardSimilarity(text, existing));
  }
  if (similarity > 0.75) deduct(12, "Article is too similar to an existing publication.");
  else if (similarity > 0.62) deduct(4, "Article overlaps substantially with an existing publication.");

  return {
    score: Math.max(0, Math.min(100, Math.round(score))),
    issues,
    wordCount: totalWords,
    headingCount: headings,
    sourceCount: draft.sources.length,
    similarity: Number(similarity.toFixed(3)),
  };
}

export function canAutoPublish(quality: QualityResult): boolean {
  return (
    quality.score >= AUTO_PUBLISH_MIN_SCORE &&
    quality.wordCount >= 650 &&
    quality.headingCount >= 4 &&
    quality.sourceCount >= 3 &&
    quality.similarity <= 0.72
  );
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
