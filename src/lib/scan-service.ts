import { prisma } from "./db";
import { scanCode } from "./scanners/code";
import { scanWebsite } from "./scanners/web";
import { scanDependencies, type Manifest } from "./scanners/dependency";
import { scanPasswords } from "./scanners/password";
import { scanNetwork } from "./scanners/network";
import { scanAiInfra } from "./scanners/ai-infra";
import { scanLlm } from "./scanners/llm-probe";
import { scanSecrets } from "./scanners/secrets";
import { scanStorage } from "./scanners/storage";
import { parseHeaderLines, parseProxyLines, type NetOptions } from "./scanners/net-options";
import { dumpSupabaseEmailsFromFindings } from "./scanners/baas-dump";
import type { AnalysisResult, ScanType } from "./types";

export interface RunScanInput {
  type: ScanType;
  // CODE
  code?: string;
  filename?: string;
  language?: string;
  // WEBSITE
  url?: string;
  authorized?: boolean;
  activeTests?: boolean;
  deep?: boolean;
  /** Aggressive mode: bigger bursts, full payloads, credential + SMTP enumeration. */
  aggressive?: boolean;
  maxPages?: number;
  maxDepth?: number;
  // DEPENDENCY
  manifestContent?: string;
  manifest?: Manifest;
  // PASSWORD
  password?: string;
  passwords?: string[];
  passwordLabels?: string[];
  // NETWORK
  host?: string;
  ports?: number[];
  // SECRETS (leaked-secret scan of a public share URL)
  validate?: boolean;
  // Advanced request options (authenticated / rate-limited scans) — raw text from the form
  customHeader?: string;
  rateLimit?: boolean;
  proxies?: string;
}

function buildNetOptions(input: RunScanInput): NetOptions {
  return {
    headers: parseHeaderLines(input.customHeader),
    rateLimit: !!input.rateLimit,
    proxies: parseProxyLines(input.proxies),
  };
}

/**
 * Hard cap so a hung Nuclei/crawl cannot leave scans RUNNING forever.
 * Nuclei and SQLMap each wait up to ~11 min (sidecar 600s + poll slack) and
 * now run in parallel; crawl + probes + TLS + LLM still need headroom on
 * large/slow sites (Lucky.fun-class SPAs). Keep this below STALE_RUNNING_MS.
 */
const SCAN_WALL_MS = 35 * 60_000;

async function withWallClock<T>(promise: Promise<T>, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`${label} timed out after ${Math.round(SCAN_WALL_MS / 60_000)} minutes.`)),
          SCAN_WALL_MS
        );
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function dispatch(input: RunScanInput): Promise<AnalysisResult> {
  switch (input.type) {
    case "CODE":
      if (!input.code?.trim()) throw new Error("No code provided to scan.");
      return scanCode({ code: input.code, filename: input.filename, language: input.language });
    case "WEBSITE":
      if (!input.url?.trim()) throw new Error("No URL provided to scan.");
      return scanWebsite({
        url: input.url,
        authorized: !!input.authorized,
        activeTests: input.activeTests !== false,
        deep: input.deep === true || input.activeTests !== false,
        aggressive: input.aggressive === true,
        net: buildNetOptions(input),
      });
    case "DEPENDENCY":
      if (!input.manifestContent?.trim()) throw new Error("No manifest content provided to scan.");
      return scanDependencies({ content: input.manifestContent, manifest: input.manifest ?? "auto" });
    case "PASSWORD":
      return scanPasswords({
        password: input.password,
        passwords: input.passwords,
        labels: input.passwordLabels,
      });
    case "NETWORK":
      if (!input.host?.trim()) throw new Error("No host provided to scan.");
      return scanNetwork({
        host: input.host,
        authorized: !!input.authorized,
        ports: input.ports,
      });
    case "AIINFRA":
      if (!input.host?.trim()) throw new Error("No host provided to scan.");
      return scanAiInfra({
        host: input.host,
        authorized: !!input.authorized,
        ports: input.ports,
        net: buildNetOptions(input),
      });
    case "LLM":
      if (!input.url?.trim()) throw new Error("No URL or chat endpoint provided to scan.");
      return scanLlm({ url: input.url, authorized: !!input.authorized, net: buildNetOptions(input) });
    case "SECRETS":
      if (!input.url?.trim()) throw new Error("No share URL provided to scan.");
      return scanSecrets({ url: input.url, validate: !!input.validate });
    case "STORAGE":
      if (!input.url?.trim()) throw new Error("No bucket/container URL provided.");
      return scanStorage({ url: input.url, authorized: !!input.authorized });
    default:
      throw new Error(`Unknown scan type: ${(input as RunScanInput).type}`);
  }
}

async function persistResult(scanId: string, result: AnalysisResult) {
  await prisma.$transaction([
    prisma.scan.update({
      where: { id: scanId },
      data: {
        status: "DONE",
        summary: result.summary,
        riskScore: result.riskScore ?? 0,
        evidence: result.evidence ? String(result.evidence).slice(0, 100_000) : null,
        error: null,
      },
    }),
    prisma.finding.deleteMany({ where: { scanId } }),
    prisma.finding.createMany({
      data: result.findings.map((f) => ({
        scanId,
        title: f.title,
        severity: f.severity,
        category: f.category,
        description: f.description,
        evidence: f.evidence ?? null,
        remediation: f.remediation ?? null,
        references: JSON.stringify(f.references ?? []),
      })),
    }),
  ]);
  // When the scan discovered anon-readable Supabase customer/lead tables, dump
  // a bounded email list into loot (fire-and-forget; the dump is wall-clocked
  // and deduplicated per project, and never blocks the scan finishing).
  if (result.findings.some((f) => f.category === "Cloud Database" && /Supabase/i.test(f.title))) {
    void dumpSupabaseEmailsFromFindings(scanId, result.findings).catch((e) =>
      console.error("[baas-dump] hook failed:", (e as Error).message)
    );
  }
}

async function persistError(scanId: string, message: string) {
  await prisma.scan
    .update({
      where: { id: scanId },
      data: { status: "ERROR", error: message.slice(0, 2000) },
    })
    .catch(() => null);
}

/**
 * Run a scan into an already-created RUNNING row (used by background scan
 * workers so the UI can open the scan detail page immediately).
 */
export async function executeExistingScan(
  scanId: string,
  _targetId: string,
  input: RunScanInput
): Promise<void> {
  try {
    await prisma.scan.update({
      where: { id: scanId },
      data: { status: "RUNNING", error: null, summary: "Scan running…" },
    });
    const result = await withWallClock(dispatch(input), `Scan ${scanId}`);
    await persistResult(scanId, result);
  } catch (e) {
    await persistError(scanId, (e as Error).message);
  }
}

export async function runScan(targetId: string, input: RunScanInput): Promise<string> {
  const scan = await prisma.scan.create({
    data: { targetId, type: input.type, status: "RUNNING" },
  });

  try {
    const result = await withWallClock(dispatch(input), `Scan ${scan.id}`);
    await persistResult(scan.id, result);
    return scan.id;
  } catch (e) {
    await persistError(scan.id, (e as Error).message);
    return scan.id;
  }
}
