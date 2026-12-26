import { analyze } from "../claude";
import type { AnalysisResult } from "../types";

const OSV_BATCH = "https://api.osv.dev/v1/querybatch";
const OSV_VULN = "https://api.osv.dev/v1/vulns";
const MAX_PACKAGES = 400;

export type Manifest = "package.json" | "package-lock.json" | "requirements.txt" | "auto";

interface PackageRef {
  name: string;
  version: string;
  ecosystem: "npm" | "PyPI";
}

function cleanVersion(v: string): string {
  return v.trim().replace(/^[\^~>=<\s]+/, "").replace(/\s.*$/, "");
}

function parsePackageJson(content: string): PackageRef[] {
  const refs: PackageRef[] = [];
  const json = JSON.parse(content);
  for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const deps = json[field];
    if (!deps) continue;
    for (const [name, range] of Object.entries(deps)) {
      const version = cleanVersion(String(range));
      if (version && /^\d/.test(version)) refs.push({ name, version, ecosystem: "npm" });
    }
  }
  return refs;
}

function parsePackageLock(content: string): PackageRef[] {
  const refs: PackageRef[] = [];
  const json = JSON.parse(content);
  const packages = json.packages ?? {};
  for (const [path, meta] of Object.entries<Record<string, unknown>>(packages)) {
    if (!path || !path.startsWith("node_modules/")) continue;
    const name = path.split("node_modules/").pop() as string;
    const version = meta?.version as string | undefined;
    if (name && version) refs.push({ name, version, ecosystem: "npm" });
  }
  // Fall back to legacy lockfile v1 "dependencies" map.
  if (refs.length === 0 && json.dependencies) {
    for (const [name, meta] of Object.entries<Record<string, unknown>>(json.dependencies)) {
      const version = meta?.version as string | undefined;
      if (version) refs.push({ name, version, ecosystem: "npm" });
    }
  }
  return refs;
}

function parseRequirements(content: string): PackageRef[] {
  const refs: PackageRef[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line || line.startsWith("-")) continue;
    const match = line.match(/^([A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9.+!-]+)/);
    if (match) refs.push({ name: match[1], version: match[2], ecosystem: "PyPI" });
  }
  return refs;
}

export function parseManifest(content: string, manifest: Manifest): PackageRef[] {
  let type = manifest;
  if (type === "auto") {
    const trimmed = content.trimStart();
    if (trimmed.startsWith("{")) {
      type = content.includes("\"lockfileVersion\"") || content.includes("node_modules/")
        ? "package-lock.json"
        : "package.json";
    } else {
      type = "requirements.txt";
    }
  }
  switch (type) {
    case "package.json":
      return parsePackageJson(content);
    case "package-lock.json":
      return parsePackageLock(content);
    case "requirements.txt":
      return parseRequirements(content);
    default:
      return [];
  }
}

interface OsvBatchResult {
  results: { vulns?: { id: string; modified: string }[] }[];
}

interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: { type: string; score: string }[];
  references?: { type: string; url: string }[];
}

export interface DependencyScanInput {
  content: string;
  manifest: Manifest;
}

export async function scanDependencies({ content, manifest }: DependencyScanInput): Promise<AnalysisResult> {
  const refs = parseManifest(content, manifest).slice(0, MAX_PACKAGES);
  if (refs.length === 0) {
    throw new Error("No pinned packages found. Provide a package.json, package-lock.json, or requirements.txt with exact versions.");
  }

  const batchRes = await fetch(OSV_BATCH, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      queries: refs.map((r) => ({ package: { name: r.name, ecosystem: r.ecosystem }, version: r.version })),
    }),
  });
  if (!batchRes.ok) {
    throw new Error(`OSV.dev query failed with status ${batchRes.status}.`);
  }
  const batch = (await batchRes.json()) as OsvBatchResult;

  // Collect (package -> vuln ids) for packages that returned hits.
  const affected: { ref: PackageRef; ids: string[] }[] = [];
  batch.results.forEach((result, i) => {
    const ids = (result.vulns ?? []).map((v) => v.id);
    if (ids.length) affected.push({ ref: refs[i], ids });
  });

  if (affected.length === 0) {
    return {
      summary: `Scanned ${refs.length} pinned package(s) against the OSV.dev vulnerability database. No known vulnerabilities were found for the exact versions provided.`,
      riskScore: 0,
      findings: [],
    };
  }

  // Fetch details for a bounded number of unique vulnerabilities.
  const uniqueIds = Array.from(new Set(affected.flatMap((a) => a.ids))).slice(0, 60);
  const details = new Map<string, OsvVuln>();
  await Promise.all(
    uniqueIds.map(async (id) => {
      try {
        const res = await fetch(`${OSV_VULN}/${id}`);
        if (res.ok) details.set(id, (await res.json()) as OsvVuln);
      } catch {
        // Best effort; missing detail just yields a thinner evidence entry.
      }
    })
  );

  const evidence = affected
    .map(({ ref, ids }) => {
      const lines = ids.map((id) => {
        const d = details.get(id);
        const aliases = d?.aliases?.length ? ` (aliases: ${d.aliases.join(", ")})` : "";
        const sev = d?.severity?.length ? ` [${d.severity.map((s) => `${s.type}:${s.score}`).join(", ")}]` : "";
        return `    - ${id}${aliases}${sev}: ${d?.summary ?? "no summary"}`;
      });
      return `${ref.ecosystem}:${ref.name}@${ref.version}\n${lines.join("\n")}`;
    })
    .join("\n\n");

  return analyze({
    task: `A dependency scan queried the OSV.dev database for ${refs.length} pinned packages and found known vulnerabilities in ${affected.length} of them. For each affected package, produce a finding with severity, the impact, and a concrete remediation (safe upgrade version if known). Prioritise by real-world risk.`,
    evidence,
  });
}
