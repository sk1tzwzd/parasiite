import { createHash } from "node:crypto";
import type { ArticleBlock } from "./types";

const STOP_WORDS = new Set([
  "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for", "from",
  "how", "i", "if", "in", "is", "it", "my", "of", "on", "or", "should", "that", "the",
  "their", "this", "to", "was", "we", "what", "when", "where", "which", "who", "why", "with",
]);

export function normalizeText(value: string): string {
  return value
    .normalize("NFKC")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
}

export function fingerprint(value: string): string {
  return createHash("sha256").update(normalizeText(value)).digest("hex");
}

export function contentHash(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

export function slugify(value: string, max = 90): string {
  return value
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, max)
    .replace(/-+$/g, "");
}

export function words(value: string): number {
  return value.trim().split(/\s+/).filter(Boolean).length;
}

export function tokens(value: string): Set<string> {
  return new Set(
    normalizeText(value)
      .replace(/[^a-z0-9\s-]/g, " ")
      .split(/\s+/)
      .filter((token) => token.length > 2 && !STOP_WORDS.has(token))
  );
}

export function jaccardSimilarity(a: string, b: string): number {
  const left = tokens(a);
  const right = tokens(b);
  if (left.size === 0 && right.size === 0) return 1;
  let intersection = 0;
  for (const token of left) if (right.has(token)) intersection += 1;
  return intersection / (left.size + right.size - intersection || 1);
}

export function articlePlainText(blocks: ArticleBlock[]): string {
  const parts: string[] = [];
  for (const block of blocks) {
    if (block.type === "heading" || block.type === "paragraph" || block.type === "quote") {
      parts.push(block.text);
    } else if (block.type === "list") {
      parts.push(block.items.join(" "));
    } else if (block.type === "callout") {
      parts.push(block.title, block.text);
    } else if (block.type === "table") {
      parts.push(block.caption ?? "", block.headers.join(" "), ...block.rows.flat());
    }
  }
  return parts.join("\n");
}

export function articleWordCount(blocks: ArticleBlock[], directAnswer: string): number {
  return words(`${directAnswer}\n${articlePlainText(blocks)}`);
}

export function isQuestionLike(value: string): boolean {
  const text = value.trim().toLowerCase();
  if (text.endsWith("?")) return true;
  return /^(what|how|why|when|where|who|which|should|can|does|do|is|are|will|would|could)\b/.test(text);
}

export function safeExternalUrl(value: string): string | null {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    return url.toString();
  } catch {
    return null;
  }
}
