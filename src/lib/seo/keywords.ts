import { prisma } from "@/lib/db";
import { ingestQuestionCandidates } from "./questions";
import type { QuestionCandidate } from "./question-sources";
import { isQuestionLike, normalizeText } from "./text";

export type KeywordMetricInput = {
  keyword: string;
  avgMonthlySearches?: number;
  volumeRange?: string;
  competition?: "LOW" | "MEDIUM" | "HIGH";
  competitionIndex?: number;
  lowBidMicros?: number;
  highBidMicros?: number;
  raw: Record<string, unknown>;
};

const HEADER_ALIASES: Record<keyof Omit<KeywordMetricInput, "raw"> | "keyword", string[]> = {
  keyword: ["keyword", "keywords", "search term", "query"],
  avgMonthlySearches: ["avg monthly searches", "average monthly searches", "monthly searches", "avg searches"],
  volumeRange: ["volume range", "monthly search range"],
  competition: ["competition", "competition level"],
  competitionIndex: ["competition indexed value", "competition index"],
  lowBidMicros: ["top of page bid low range", "low top of page bid"],
  highBidMicros: ["top of page bid high range", "high top of page bid"],
};

function headerKey(value: string): string {
  return normalizeText(value).replace(/[^a-z0-9]+/g, " ").trim();
}

export function parseCsvRows(csv: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let index = 0; index < csv.length; index++) {
    const char = csv[index]!;
    if (quoted) {
      if (char === '"' && csv[index + 1] === '"') {
        field += '"';
        index += 1;
      } else if (char === '"') {
        quoted = false;
      } else {
        field += char;
      }
      continue;
    }
    if (char === '"') {
      quoted = true;
    } else if (char === ",") {
      row.push(field);
      field = "";
    } else if (char === "\n" || char === "\r") {
      if (char === "\r" && csv[index + 1] === "\n") index += 1;
      row.push(field);
      if (row.some((cell) => cell.trim())) rows.push(row);
      row = [];
      field = "";
      if (rows.length > 20_000) break;
    } else {
      field += char;
    }
  }
  if (field.length || row.length) {
    row.push(field);
    if (row.some((cell) => cell.trim())) rows.push(row);
  }
  return rows;
}

function decimal(value: string): number | undefined {
  const match = value.replace(/,/g, "").match(/\d+(?:\.\d+)?/);
  if (!match) return undefined;
  const number = Number(match[0]);
  return Number.isFinite(number) ? number : undefined;
}

/** Parse Google's 1.2K / 1,200 / 10K–100K volume cells. */
export function parseVolume(value: string): { exact?: number; range?: string } {
  const cleaned = value.trim().replace(/[€£$¥]/g, "").replace(/\s+/g, " ");
  if (!cleaned || cleaned === "—" || cleaned === "-") return {};
  const multiplier = (suffix: string | undefined) =>
    suffix?.toLowerCase() === "k" ? 1_000 : suffix?.toLowerCase() === "m" ? 1_000_000 : 1;

  const exactMatch = cleaned.match(/^([\d,.]+)\s*([km])?$/i);
  if (exactMatch) {
    const base = Number(exactMatch[1]!.replace(/,/g, ""));
    if (Number.isFinite(base)) {
      const exact = Math.round(base * multiplier(exactMatch[2]));
      return { exact, range: cleaned };
    }
  }

  const rangeMatch = cleaned.match(/^([\d,.]+)\s*([km])?\s*[–-]\s*([\d,.]+)\s*([km])?$/i);
  if (rangeMatch) {
    const low = Number(rangeMatch[1]!.replace(/,/g, "")) * multiplier(rangeMatch[2]);
    const high = Number(rangeMatch[3]!.replace(/,/g, "")) * multiplier(rangeMatch[4]);
    if (Number.isFinite(low) && Number.isFinite(high)) return { range: cleaned };
  }

  const free = decimal(cleaned);
  return free === undefined ? { range: cleaned } : { exact: Math.round(free), range: cleaned };
}

function parseCompetition(value: string): "LOW" | "MEDIUM" | "HIGH" | undefined {
  const normalized = value.trim().toUpperCase();
  return normalized === "LOW" || normalized === "MEDIUM" || normalized === "HIGH" ? normalized : undefined;
}

export function parseKeywordPlannerCsv(csv: string): {
  rows: KeywordMetricInput[];
  errors: string[];
} {
  if (Buffer.byteLength(csv, "utf8") > 5_000_000) {
    return { rows: [], errors: ["CSV exceeds 5 MB."] };
  }
  const parsed = parseCsvRows(csv);
  let headerIndex = -1;
  let columns: Partial<Record<keyof KeywordMetricInput, number>> = {};
  for (let index = 0; index < Math.min(parsed.length, 20); index++) {
    const normalized = parsed[index]!.map(headerKey);
    const keywordIndex = normalized.findIndex((cell) => HEADER_ALIASES.keyword.includes(cell));
    if (keywordIndex < 0) continue;
    const found: Partial<Record<keyof KeywordMetricInput, number>> = { keyword: keywordIndex };
    for (const [field, aliases] of Object.entries(HEADER_ALIASES)) {
      if (field === "keyword") continue;
      const foundIndex = normalized.findIndex((cell) => aliases.includes(cell));
      if (foundIndex >= 0) found[field as keyof KeywordMetricInput] = foundIndex;
    }
    if (found.avgMonthlySearches !== undefined || found.volumeRange !== undefined) {
      headerIndex = index;
      columns = found;
      break;
    }
  }
  if (headerIndex < 0) {
    return {
      rows: [],
      errors: ["Could not find Keyword, Avg. monthly searches and optional metrics columns. Export an English Keyword Planner CSV."],
    };
  }

  const errors: string[] = [];
  const rows: KeywordMetricInput[] = [];
  const seen = new Set<string>();
  for (let index = headerIndex + 1; index < parsed.length; index++) {
    const cells = parsed[index]!;
    const keyword = (cells[columns.keyword!] ?? "").trim().slice(0, 250);
    if (!keyword || keyword === "—") continue;
    const key = normalizeText(keyword);
    if (seen.has(key)) continue;
    seen.add(key);
    const averageCell = columns.avgMonthlySearches !== undefined ? cells[columns.avgMonthlySearches] ?? "" : "";
    const rangeCell = columns.volumeRange !== undefined ? cells[columns.volumeRange] ?? "" : "";
    const volume = parseVolume(averageCell || rangeCell);
    const competitionIndexRaw = columns.competitionIndex !== undefined ? cells[columns.competitionIndex] ?? "" : "";
    const lowBidRaw = columns.lowBidMicros !== undefined ? cells[columns.lowBidMicros] ?? "" : "";
    const highBidRaw = columns.highBidMicros !== undefined ? cells[columns.highBidMicros] ?? "" : "";
    rows.push({
      keyword,
      ...(volume.exact !== undefined ? { avgMonthlySearches: volume.exact } : {}),
      ...(volume.range ? { volumeRange: volume.range.slice(0, 100) } : {}),
      ...(columns.competition !== undefined ? { competition: parseCompetition(cells[columns.competition] ?? "") } : {}),
      ...(decimal(competitionIndexRaw) !== undefined ? { competitionIndex: Math.round(decimal(competitionIndexRaw)!) } : {}),
      ...(decimal(lowBidRaw) !== undefined ? { lowBidMicros: Math.round(decimal(lowBidRaw)! * 1_000_000) } : {}),
      ...(decimal(highBidRaw) !== undefined ? { highBidMicros: Math.round(decimal(highBidRaw)! * 1_000_000) } : {}),
      raw: {
        keyword,
        volume: volume.range ?? "",
        competition: cells[columns.competition ?? -1] ?? "",
      },
    });
    if (rows.length >= 10_000) {
      errors.push("Import stopped at 10,000 unique keyword rows.");
      break;
    }
  }
  return { rows, errors };
}

export async function importKeywordMetrics(
  creatorId: string,
  csv: string,
  options: { language: string; region: string }
): Promise<{ imported: number; questions: number; errors: string[] }> {
  const parsed = parseKeywordPlannerCsv(csv);
  if (parsed.rows.length === 0) return { imported: 0, questions: 0, errors: parsed.errors };

  let imported = 0;
  const questionCandidates: QuestionCandidate[] = [];
  for (const row of parsed.rows) {
    const normalized = normalizeText(row.keyword);
    await prisma.seoKeywordMetric.upsert({
      where: {
        creatorId_normalized_language_region: {
          creatorId,
          normalized,
          language: options.language,
          region: options.region,
        },
      },
      create: {
        creatorId,
        keyword: row.keyword,
        normalized,
        language: options.language,
        region: options.region,
        avgMonthlySearches: row.avgMonthlySearches,
        volumeRange: row.volumeRange,
        competition: row.competition,
        competitionIndex: row.competitionIndex,
        lowBidMicros: row.lowBidMicros,
        highBidMicros: row.highBidMicros,
        rawJson: JSON.stringify(row.raw).slice(0, 4_000),
      },
      update: {
        keyword: row.keyword,
        avgMonthlySearches: row.avgMonthlySearches,
        volumeRange: row.volumeRange,
        competition: row.competition,
        competitionIndex: row.competitionIndex,
        lowBidMicros: row.lowBidMicros,
        highBidMicros: row.highBidMicros,
        rawJson: JSON.stringify(row.raw).slice(0, 4_000),
        importedAt: new Date(),
      },
    });
    imported += 1;
    if (questionCandidates.length < 300 && isQuestionLike(row.keyword)) {
      questionCandidates.push({
        text: row.keyword,
        language: options.language,
        region: options.region,
        sourceKind: "KEYWORD_PLANNER",
        sourceUrl: "",
        sourceTitle: "Google Keyword Planner import",
        signal: Math.min(100, Math.round(Math.log10((row.avgMonthlySearches ?? 0) + 1) * 18)),
      });
    }
  }
  const queued = await ingestQuestionCandidates(creatorId, questionCandidates);
  return { imported, questions: queued.created, errors: parsed.errors };
}
