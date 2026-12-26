import Anthropic from "@anthropic-ai/sdk";
import { analysisSchema, type AnalysisResult, computeRiskScore, type Severity } from "./types";
import { AI_NAME } from "./site";

export const CLAUDE_MODEL = process.env.CLAUDE_MODEL || "deepseek-chat";

let client: Anthropic | null = null;

/**
 * Identity-linked API keys must name the workspace they act in on every
 * request (`anthropic-workspace-id`); classic keys don't need it.
 */
export function anthropicWorkspaceId(): string | undefined {
  return process.env.ANTHROPIC_WORKSPACE_ID?.trim() || undefined;
}

export function getClient(): Anthropic {
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey || apiKey.includes("REPLACE_ME")) {
    throw new Error(
      "ANTHROPIC_API_KEY is not configured. Add it to your .env file (see .env.example)."
    );
  }
  if (!client) {
    const workspace = anthropicWorkspaceId();
    client = new Anthropic({
      apiKey,
      defaultHeaders: workspace ? { "anthropic-workspace-id": workspace } : undefined,
    });
  }
  return client;
}

const SYSTEM_PROMPT = `You are ${AI_NAME}, the analysis engine of PARASIITE.
You receive raw evidence collected by deterministic scanners (source code,
HTTP/TLS metadata, injection probe results, or known-vulnerability records)
and turn it into precise, actionable security findings.

Rules:
- Always write the summary, finding titles, descriptions, evidence and remediation in English, regardless of the language of the input, target, or evidence.
- Only report issues supported by the evidence provided. Do not invent CVEs.
- Treat confirmed SQL injection / XSS probe hits as HIGH or CRITICAL unless clearly a false positive.
- Severity must reflect real-world exploitability and impact.
- Prefer concrete, copy-pasteable remediation advice (parameterized queries, output encoding, etc.).
- Deduplicate: one finding per distinct issue.
- If the evidence shows no meaningful issues, return an empty findings array and
  say so in the summary.

You MUST respond with a single JSON object and nothing else (no markdown fences,
no prose before or after). The JSON must match exactly this shape:
{
  "summary": string,                       // 2-4 sentence executive summary
  "riskScore": number,                     // 0-100 overall risk (optional)
  "findings": [
    {
      "title": string,
      "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO",
      "category": string,                  // e.g. "Injection", "Security Headers", "Vulnerable Dependency"
      "description": string,
      "evidence": string,                  // the specific snippet/header/CVE that proves it
      "remediation": string,
      "references": string[]               // URLs (OWASP, CWE, CVE, docs)
    }
  ]
}`;

// Extract the first balanced JSON object from a model response, tolerating any
// stray text or code fences the model may add despite instructions.
function extractJson(text: string): string {
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1] : text;
  const start = candidate.indexOf("{");
  const end = candidate.lastIndexOf("}");
  if (start === -1) {
    throw new Error("No JSON object found in model response.");
  }
  // When the response was truncated mid-object there may be no closing brace;
  // return from the first "{" onward so the repair pass can finish it.
  return end > start ? candidate.slice(start, end + 1) : candidate.slice(start);
}

// Best-effort cleanup of common model JSON defects (trailing commas).
function cleanJson(raw: string): string {
  return raw.replace(/,(\s*[}\]])/g, "$1");
}

/**
 * Repair JSON truncated by the model's token limit: close any strings and
 * balance the remaining "]" / "}" so a partial-but-valid object can be parsed.
 * Findings that were fully emitted before truncation are preserved.
 */
function repairTruncatedJson(raw: string): string {
  const stack: string[] = [];
  let inString = false;
  let escaped = false;
  let result = "";

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    result += ch;
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === "{" || ch === "[") stack.push(ch);
    else if (ch === "}" || ch === "]") stack.pop();
  }

  // Drop a dangling trailing token like `"title": "abc` or `, "sev` that would
  // otherwise be invalid, then close the structure.
  if (inString) result += '"';
  // Remove a trailing partial property/value (last comma onward) if the buffer
  // does not end cleanly on a value/closing brace.
  const trimmed = result.replace(/[\s,]*$/, "");
  result = trimmed;

  for (let i = stack.length - 1; i >= 0; i--) {
    result += stack[i] === "{" ? "}" : "]";
  }
  return result;
}

function parseAnalysis(text: string): AnalysisResult {
  const jsonText = extractJson(text);
  const attempts = [jsonText, cleanJson(jsonText), cleanJson(repairTruncatedJson(jsonText))];
  let lastErr: unknown;
  for (const attempt of attempts) {
    try {
      return analysisSchema.parse(JSON.parse(attempt));
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error("Could not parse model response.");
}

export interface AnalyzeOptions {
  // Human-readable description of what is being analysed.
  task: string;
  // The raw evidence gathered by a scanner.
  evidence: string;
  maxTokens?: number;
}

// Core "brain" call: send evidence to the model and parse a validated result.
// Supports any Anthropic-compatible endpoint (Anthropic direct, or DeepSeek via
// ANTHROPIC_BASE_URL=https://api.deepseek.com/anthropic).
export async function analyze({ task, evidence, maxTokens = 8192 }: AnalyzeOptions): Promise<AnalysisResult> {
  const anthropic = getClient();

  const callModel = async (extraSystem = "") => {
    const message = await anthropic.messages.create({
      model: CLAUDE_MODEL,
      max_tokens: maxTokens,
      system: SYSTEM_PROMPT + extraSystem,
      messages: [
        {
          role: "user",
          content: `Task: ${task}\n\nEvidence to analyse:\n\n${evidence}`,
        },
      ],
    });
    return message.content
      .filter((block): block is Anthropic.TextBlock => block.type === "text")
      .map((block) => block.text)
      .join("\n")
      .trim();
  };

  let parsed: AnalysisResult;
  try {
    parsed = parseAnalysis(await callModel());
  } catch {
    // One retry: remind the model to emit ONLY compact valid JSON and to keep
    // it small enough to fit (fewer, higher-signal findings).
    const retryText = await callModel(
      "\n\nCRITICAL: Your previous response could not be parsed. Respond with ONLY a single compact, valid JSON object (no markdown, no prose). Keep it within the token budget by reporting the most important findings first and writing concise descriptions."
    );
    parsed = parseAnalysis(retryText);
  }

  // Always recompute the risk score from findings for consistency, falling back
  // to the model's own estimate only when there are zero findings.
  const computed = computeRiskScore(
    parsed.findings.map((f) => ({ severity: f.severity as Severity }))
  );
  return {
    ...parsed,
    riskScore: parsed.findings.length > 0 ? computed : parsed.riskScore ?? 0,
  };
}

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

// Grounded chat used on the scan detail page. Context is the scan findings.
export async function chat(context: string, history: ChatMessage[]): Promise<string> {
  const anthropic = getClient();

  const message = await anthropic.messages.create({
    model: CLAUDE_MODEL,
    max_tokens: 2048,
    system: `You are ${AI_NAME}, PARASIITE's security analyst.
Always answer in English.
Answer questions about the scan results below. Be concise, technical and
practical. If asked about something not covered by the findings, say so and give
general best-practice guidance. Do not fabricate findings.\n\nSCAN CONTEXT:\n${context}`,
    messages: history.map((m) => ({ role: m.role, content: m.content })),
  });

  return message.content
    .filter((block): block is Anthropic.TextBlock => block.type === "text")
    .map((block) => block.text)
    .join("\n")
    .trim();
}
