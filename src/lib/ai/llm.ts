/**
 * Minimal JSON-mode LLM call for PARASIITE's AI agents.
 * Reuses the existing Anthropic-compatible client (getClient/CLAUDE_MODEL),
 * so the same API key / base URL as the analysis engine is used.
 */
import type Anthropic from "@anthropic-ai/sdk";
import { CLAUDE_MODEL, getClient } from "@/lib/claude";

export type JsonAgentResult<T> = {
  data: T;
  inputTokens: number;
  outputTokens: number;
  model: string;
  rawText: string;
};

/** Find the first balanced JSON object in a model reply (strings/escapes aware). */
export function findBalancedJson(text: string): string | null {
  const start = text.indexOf("{");
  if (start === -1) return null;
  const stack: string[] = [];
  let inString = false;
  let escaped = false;
  for (let i = start; i < text.length; i++) {
    const ch = text[i]!;
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === "{") stack.push("}");
    else if (ch === "[") stack.push("]");
    else if (ch === "}" || ch === "]") {
      const expected = stack.pop();
      if (expected !== ch) return null;
      if (stack.length === 0) return text.slice(start, i + 1);
    }
  }
  return null;
}

function extractText(message: Anthropic.Message): string {
  return message.content
    .filter((b): b is Anthropic.TextBlock => b.type === "text")
    .map((b) => b.text)
    .join("\n")
    .trim();
}

/**
 * Call the model and parse a validated JSON payload. Retries once with a
 * stricter reminder when the reply is not parseable/valid.
 */
export async function callJsonModel<T>(opts: {
  system: string;
  user: string;
  maxTokens?: number;
  parse: (raw: unknown) => T;
}): Promise<JsonAgentResult<T>> {
  const client = getClient();
  const maxTokens = Math.min(Math.max(opts.maxTokens ?? 2048, 256), 8000);
  let lastError: unknown = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    const message = await client.messages.create({
      model: CLAUDE_MODEL,
      max_tokens: maxTokens,
      system:
        opts.system +
        (attempt > 0
          ? "\n\nCRITICAL: Your previous reply could not be parsed. Return ONLY one compact, valid JSON object. No markdown fences, no prose."
          : ""),
      messages: [{ role: "user", content: opts.user }],
    });
    const text = extractText(message);
    const jsonText = findBalancedJson(text);
    if (jsonText) {
      try {
        const parsed = JSON.parse(jsonText) as unknown;
        const data = opts.parse(parsed);
        return {
          data,
          inputTokens: message.usage?.input_tokens ?? 0,
          outputTokens: message.usage?.output_tokens ?? 0,
          model: CLAUDE_MODEL,
          rawText: text,
        };
      } catch (error) {
        lastError = error;
      }
    } else {
      lastError = new Error("Model reply did not contain a JSON object.");
    }
  }
  throw lastError instanceof Error ? lastError : new Error("Could not parse the model response.");
}
